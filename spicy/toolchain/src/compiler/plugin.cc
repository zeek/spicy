// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <string>
#include <variant>
#include <vector>

#include <hilti/ast/builder/builder.h>
#include <hilti/compiler/driver.h>

#include <spicy/ast/builder/builder.h>
#include <spicy/autogen/config.h>
#include <spicy/compiler/detail/codegen/codegen.h>
#include <spicy/compiler/detail/coercer.h>
#include <spicy/compiler/detail/ir/backends/hilti/backend.h>
#include <spicy/compiler/detail/ir/ir.h>
#include <spicy/compiler/detail/parser/driver.h>
#include <spicy/compiler/detail/plugin.h>
#include <spicy/compiler/detail/printer.h>
#include <spicy/compiler/detail/resolver.h>
#include <spicy/compiler/detail/scope-builder.h>
#include <spicy/compiler/detail/type-unifier.h>
#include <spicy/compiler/detail/validator.h>

using namespace spicy;
using namespace spicy::detail;

hilti::Plugin spicy::detail::createSpicyPlugin() {
    return hilti::Plugin{
        .component = "Spicy",
        .order = 5, // before HILTI
        .extension = ".spicy",
        .cxx_includes = {"spicy/rt/libspicy.h"},

        .library_paths = [](hilti::Context* /* ctx */) { return spicy::configuration().spicy_library_paths; },

        .unify_type = type_unifier::detail::unifyType,

        .parse =
            [](hilti::Builder* builder, std::istream& in, const hilti::rt::filesystem::path& path) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                return parser::parseSource(spicy_builder, in, path.generic_string());
            },

        .coerce_ctor =
            [](hilti::Builder* builder, Ctor* c, QualifiedType* dst, bitmask<hilti::CoercionStyle> style) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                return coercer::coerceCtor(spicy_builder, c, dst, style);
            },

        .coerce_type =
            [](hilti::Builder* builder, QualifiedType* t, QualifiedType* dst, bitmask<hilti::CoercionStyle> style) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                return coercer::coerceType(spicy_builder, t, dst, style);
            },

        .ast_init =
            [](hilti::Builder* builder, hilti::ASTRoot* /*root*/) {
                hilti::util::timing::Collector _("spicy/compiler/ast/init");

                if ( builder->options().import_standard_modules ) {
                    builder->context()->importModule(builder, "hilti", {}, ".hlt", {}, {});
                    builder->context()->importModule(builder, "spicy_rt", {}, ".hlt", {}, {});
                    builder->context()->importModule(builder, "spicy", {}, ".spicy", {}, {});
                }
            },

        .ast_build_scopes =
            [](hilti::Builder* builder, hilti::ASTRoot* root) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                scope_builder::build(spicy_builder, root);
                return false;
            },

        .ast_resolve =
            [](hilti::Builder* builder, Node* root) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                return resolver::resolve(spicy_builder, root);
            },

        .ast_validate_pre =
            [](hilti::Builder* builder, hilti::ASTRoot* m) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                validator::validatePre(spicy_builder, m);
                return false;
            },

        .ast_validate_post =
            [](hilti::Builder* builder, hilti::ASTRoot* root) {
                assert(dynamic_cast<spicy::Builder*>(builder));
                auto* spicy_builder = static_cast<spicy::Builder*>(builder);
                validator::validatePost(spicy_builder, root);
                return false;
            },

        .ast_print = [](Node* node, hilti::printer::Stream& out) { return printer::print(out, node); },

        .ast_print_id = [](const ID& id, hilti::printer::Stream& out) { return printer::printID(out, id); },

        .ast_transform = [](hilti::Builder* builder, hilti::ASTRoot* m) -> bool {
            assert(dynamic_cast<spicy::Builder*>(builder));
            auto* spicy_builder = static_cast<spicy::Builder*>(builder);

            // The experimental route either replaces the complete source compilation or falls back intact.
            if ( builder->options().getAuxOption<bool>("spicy.experimental_ir", false) ) {
                auto result = ir::build(spicy_builder);
                if ( ! result ) {
                    // A failure inside Spicy IR is not a reason to fall back.
                    hilti::logger().error(hilti::util::fmt("Spicy IR: %s", result.error().description()));
                    return false;
                }

                auto suppressed =
                    builder->options().getAuxOption<std::vector<std::string>>("spicy.suppressed_warnings", {});

                if ( const auto* failed = std::get_if<ir::Failed>(&*result) ) {
                    ir::report(failed->package, failed->diagnostics, suppressed);
                    return false;
                }

                if ( const auto* error = std::get_if<ir::Error>(&*result) ) {
                    // A malformed Spicy IR package is a hard failure; do not run the legacy generator.
                    hilti::logger().error(ir::render(error->package, error->errors));
                    return false;
                }

                if ( const auto* unsupported = std::get_if<ir::Unsupported>(&*result) ) {
                    for ( const auto& f : unsupported->features )
                        HILTI_DEBUG(spicy::logging::debug::IR,
                                    hilti::util::fmt("unsupported: %s (%s)", f.feature, f.reason));

                    HILTI_DEBUG(spicy::logging::debug::IR, "falling back to the standard code generator");
                }
                else {
                    // A successful Spicy IR build; try the HILTI backend before deciding whether the
                    // legacy generator runs at all for this compilation.
                    const auto& success = std::get<ir::Success>(*result);

                    // Report diagnostics even if the backend falls back. User errors stop compilation.
                    if ( ir::report(success.package, success.diagnostics, suppressed) )
                        return false;

                    auto lowering = ir::backend::hilti::lower(*spicy_builder, success.package, success.bindings);

                    if ( auto* ir_module = std::get_if<hilti::declaration::Module*>(&lowering) ) {
                        auto ir_uid = spicy_builder->context()->addModuleToAST(*ir_module);

                        // Also add to driver
                        auto* driver = spicy_builder->context()->driver();
                        if ( ! driver ) {
                            hilti::logger().error("Spicy IR: no driver available to register the HILTI backend module");
                            return false;
                        }

                        if ( auto rc = driver->addInput(ir_uid); ! rc ) {
                            hilti::logger().error(
                                hilti::util::fmt("Spicy IR: failed to register HILTI backend module: %s", rc.error()));
                            return false;
                        }

                        // Already created/registered the module, so mark the
                        // Spicy ones as skip so later steps don't expect C++
                        // code for them.
                        for ( auto* decl : m->children() )
                            if ( auto* module = decl->tryAs<hilti::declaration::Module>();
                                 module && module->uid().process_extension == ".spicy" )
                                module->setSkipImplementation(true);

                        HILTI_DEBUG(spicy::logging::debug::IR, "attached IR-produced HILTI module");

                        // Don't run the Spicy->hilti generator.
                        return true;
                    }

                    const auto& backend_unsupported = std::get<ir::Unsupported>(lowering);
                    for ( const auto& f : backend_unsupported.features )
                        HILTI_DEBUG(spicy::logging::debug::IR,
                                    hilti::util::fmt("HILTI backend unsupported: %s (%s)", f.feature, f.reason));

                    HILTI_DEBUG(spicy::logging::debug::IR, "falling back to the standard code generator");
                }
            }

            return CodeGen(spicy_builder).compileAST(m);
        },
    };
}
