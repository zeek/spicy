// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <utility>

#include <hilti/ast/attribute.h>
#include <hilti/ast/builder/builder.h>
#include <hilti/ast/forward.h>
#include <hilti/ast/visitor.h>
#include <hilti/base/logger.h>
#include <hilti/base/timing.h>
#include <hilti/compiler/context.h>
#include <hilti/compiler/detail/cfg.h>
#include <hilti/compiler/detail/optimizer/pass-id.h>

namespace hilti::logging::debug {
inline const hilti::logging::DebugStream Optimizer("optimizer");
inline const hilti::logging::DebugStream OptimizerPasses("optimizer-passes");
inline const hilti::logging::DebugStream OptimizerDump("optimizer-dump");
} // namespace hilti::logging::debug

namespace hilti::detail {

class Optimizer;

namespace optimizer {

struct CollectorCallers;
struct PassInfo;

namespace visitor {
class Collector;
class Mutator;
} // namespace visitor

/**
 * Tracks the current state of the AST during optimization.
 *
 * An optimizer instance maintains one such state object that persists across
 * all optimization passes. The state is provided to all optimization passes
 * and acts primarily as a source for knowledge about the AST. Internally, it
 * also tracks modifications made to the AST so far, and provides helper
 * functions to update the AST later as needed by those modifications.
 */
class ASTState {
public:
    /** Returns the AST context being optimized. */
    auto* context() { return _context; }

    /**
     * While a pass is running, returns information about it.
     *
     * Must not be called when no pass is active. In other words, call it only
     * from inside a pass's `run()` callback.
     *
     * @return the pass info
     */
    const auto& pass() const {
        assert(_pinfo);
        return *_pinfo;
    }

    /** Returns the CFG cache in use. */
    auto* cfgCache() { return _cfg_cache; }

    /**
     * Records that a function part of the AST has been modified. This will
     * later trigger a re-computation of state related to that function by
     * `updateAST()`.
     *
     * @param function the modified function
     */
    void functionChanged(hilti::Function* function);

    /**
     * Records that a module part of the AST has been modified. This will later
     * trigger a re-computation of state related to that module by
     * `updateAST()`.
     *
     * @param module the modified module
     */
    void moduleChanged(declaration::Module* module);

protected:
    friend class hilti::detail::Optimizer;
    friend class visitor::Collector;
    friend class visitor::Mutator;

    /**
     * Constructor.
     *
     * @param ctx the AST context being optimized
     * @param builder the AST builder to use for AST changes by optimization passes
     * @param cfg_cache the CFG cache to use
     */
    ASTState(ASTContext* ctx, Builder* builder, cfg::Cache* cfg_cache);

    /**
     * Records a pass as the one currently running.
     *
     * @param pinfo the info for the pass to record
     * @return a scope guard that unsets the current pass when it goes out of scope
     */
    auto trackPass(const PassInfo* pinfo) {
        _pinfo = pinfo;
        return util::scope_exit([&] { _pinfo = nullptr; });
    }

    /**
     * Updates the AST state after modifications made by a pass. This may run
     * additional visitors over the AST, such as the HILTI resolver, based on
     * (1) modifications recorded by `functionChanged()` and `moduleChanged()`;
     * and (2) any AST post-processing the pass needs after its modifications.
     * Assuming that the pass (1) properly recorded all modifications it made,
     * and (2) correctly specified any guarantees it provides about the AST
     * state after its processing, the AST will be in a fully resolved &
     * consistent state afterwards, ready for other optimization passes to run,
     * or the optimizer to finish.
     *
     * @param pinfo the info for the pass that made the modifications
     */
    void updateAST(const optimizer::PassInfo& pinfo);

#ifndef NDEBUG
    /**
     * Runs a series on internal consistency checks on the AST. This re-runs
     * various checks and visitors over the AST, including a full resolver
     * pass, to ensure that the AST is in a fully resolved & consistent state.
     * It will abort execution with an internal error if it finds any issues
     * with the AST. As this method is expensive, it is only available in debug
     * builds.
     *
     * @param pass_id the ID of the pass after which the check is being run for
     * debug logging
     */
    void checkAST(PassID pass_id);
#endif

private:
    // Re-resolves the AST after modifications made by a pass.
    bool _resolve(Node* node);

    ASTContext* _context = nullptr;
    Builder* _builder = nullptr;
    cfg::Cache* _cfg_cache = nullptr;
    const PassInfo* _pinfo = nullptr;

    std::unordered_set<Function*> _modified_functions;          // maps modified functions to its containing module
    std::unordered_set<declaration::Module*> _modified_modules; // set of modified modules
};

/**
 * Enum specifying post-processing steps that optimization passes do *not*
 * require after processing an AST. Generally, after each pass, the optimizer
 * will re-run various resolver visitors to bring it back into a fully resolved
 * and consistent state. For efficiency, passes can indicate through a bitmask
 * which of those steps they do not require, because they guarantee that their
 * modifications will not have invalidated those aspects of the AST.
 */
enum class Guarantees : uint16_t {
    CFGUnchanged = (1U << 1U),    /**< control flow graphs remain unchanged even for modified functions */
    ConstantsFolded = (1U << 2U), /**< all constant expressions remain fully folded */
    Resolved = (1U << 3U),        /**< AST remains fully resolved with regards to anything the AST resolver does */

    None = 0U,               /**< no guarantees provided, recompute everything */
    All = ((1U << 16U) - 1U) /**< AST still fully up to date in all regards, nothing to recompute */
};

extern std::string to_string(bitmask<Guarantees> r);

/**
 * Information describing an optimization pass, telling the optimizer when and
 * how to run it, and in what state it will leave the AST.
 *
 * More specifically, we rely on the following contract between the optimizer
 * and an optimization pass:
 *
 * - The pass's `run()` callback will be called by the optimizer to perform any
 *   modifications on the AST as desired. The optimizer guarantees that at the
 *   time of the call, the AST is in a fully resolved, consistent, and
 *   validated state, just as if it had come out of the pre-optimizer AST
 *   processing.
 *
 * - The pass is free to perform any modifications on the AST. However, it must
 *   do so only inside a class derived from `optimizer::visitor::Mutator`, and
 *   use the APIs provided by that class (incl. any of its bases) to make, or
 *   at least record, changes. That means that for node replacements or
 *   removals, it should generally call the corresponding `replaceNode()` or
 *   `removeNode()` methods. For other types of changes (including
 *   replacements/removals that cannot be expressed directly through those
 *   methods), it can make them directly to the AST, but must call the
 *   mutator's `recordChange()` method to inform the optimizer about it. This
 *   is so that the optimizer can track what parts of the AST have been
 *   modified, to later potentially re-compute their AST state.
 *
 * - When the pass finishes, it must indicate through its return type whether
 *   modifications have been made. This should usually just be the result of
 *   the `Modifier`'s` ``run()` method (which, in turn, is the mutator's
 *   `isModified()` state).
 *
 * - When the pass finishes, optimizer will run post-processing on the parts of
 *   the AST that were modified to bring the AST back into a fully resolved and
 *   consistent state, before it then proceeds with further passes or
 *   eventually hands off to code generation. Optionally, the pass can indicate
 *   through its `guarantees` field any post-processing steps the optimizer can
 *   skip because the pass won't have modified anything pertaining to those
 *   steps.
 */
struct PassInfo {
    /**
     * Callback executing the pass's main logic. This will typically run a
     * `visitor::Mutator` over the AST to make modifications as desired; see
     * the contract described above. The callback must return true if it
     * modified the AST, false otherwise.
     */
    using Callback = bool (*)(Optimizer* opt);

    PassID id;             /**< pass's unique ID, also defining the order among passes when to run */
    bool one_time = false; /**< if true, the pass runs only once in the first round */
    bool iterate = false;  /**< if true, the pass is re-run until it makes no further modifications */
    bitmask<Guarantees> guarantees = Guarantees::None; /**< AST guarantees the pass provides after processing */
    Callback run; /**< the callback executing the pass's main logic, per the contract described above */

    bool operator<(const PassInfo& other) const { return id < other.id; }
};

} // namespace optimizer

/** The HILTI optimizer, applying a series of optimization passes to an AST. */
class Optimizer {
public:
    /**
     * Creates a new optimizer for the given AST context.
     *
     * @param ctx the AST context to operator on
     */
    Optimizer(Builder* builder, cfg::Cache* cfg_cache);

    /**
     * Applies all optimizations to an AST. The AST must have been fully
     * resolved before running optimization, and will be returned fully resolved
     * as well.
     *
     * @return `Nothing` on success, error otherwise
     */
    hilti::Result<Nothing> run();

    /** Returns the AST context being optimized. */
    auto* context() const { return _builder->context(); }

    /** Returns the AST builder to use for AST changes by optimization passes. */
    auto* builder() const { return _builder; }

    /** Returns the current compiler options. */
    const auto& options() const { return context()->compilerContext()->options(); }

    /**
     * Returns the current AST state.
     *
     * The state persists across the lifetime of the optimizer instance. It
     * reflects, and records, the progress of the optimization so far.
     */
    optimizer::ASTState* state() { return &_state; }

    /**
     * Returns true if the optimizer may modify a given type in ways that
     * are externally visible, including removing it entirely.
     *
     * @param t the type declaration to check
     */
    bool mayModifyOrRemove(const declaration::Type* t) const {
        if ( _exported_types.contains(t) )
            return false;

        if ( t->attributes()->find(attribute::kind::AlwaysEmit) )
            return false;

        if ( t->attributes()->find(attribute::kind::Cxxname) )
            return false;

        if ( t->isPublic() && options().public_api_mode == Options::PublicAPIMode::Strict )
            return false;

        return true;
    }

    /**
     * Returns true if the optimizer may remove a given function entirely.
     *
     * @param f the function declaration to check
     */
    bool mayRemove(const declaration::Function* f) const {
        auto calling_convention = f->function()->ftype()->callingConvention();
        if ( f->linkage() != declaration::Linkage::Struct &&
             (calling_convention == type::function::CallingConvention::Extern ||
              calling_convention == type::function::CallingConvention::ExternNoSuspend) )
            return false;

        if ( f->function()->attributes()->find(attribute::kind::AlwaysEmit) )
            return false;

        if ( f->function()->attributes()->find(attribute::kind::Cxxname) )
            return false;

        if ( f->linkage() == declaration::Linkage::PreInit || f->linkage() == declaration::Linkage::Init ||
             f->linkage() == declaration::Linkage::Export ) {
            return false;
        }

        if ( f->isPublic() && options().public_api_mode == Options::PublicAPIMode::Strict )
            return false;

        if ( const auto* type_decl = f->linkedDeclaration(context()); type_decl && ! mayModifyOrRemove(type_decl) )
            return false;

        return true;
    }

    /**
     * Returns true if the optimizer may modify a given function in ways that
     * are externally visible. Permitted modifications do not include removing
     * the function entirely, there's `mayRemove()` for that.
     *
     * @param f the function declaration to check
     * @param callers collected call sites and function-value uses for the current AST
     */
    bool mayModify(const declaration::Function* f, const optimizer::CollectorCallers& callers) const;

    /** Returns true if the optimizer may change the signature of a method declared as a struct field. */
    bool mayModify(const declaration::Field* f, const optimizer::CollectorCallers& callers) const;

    /**
     * Returns true if the optimizer may modify a given struct field in ways that
     * are externally visible, including removing it entirely.
     *
     * @param f the field declaration to check
     */
    bool mayModifyOrRemove(const declaration::Field* f) const {
        const auto* struct_ = f->linkedType(context())->tryAs<type::Struct>();
        if ( ! struct_ )
            // Do not modify fields of non-struct types.
            return false;

        const auto* struct_decl = struct_->typeDeclaration();
        if ( ! struct_decl )
            return false; // some anonymous struct

        if ( ! mayModifyOrRemove(struct_decl) )
            return false;

        if ( f->attributes()->find(attribute::kind::AlwaysEmit) )
            return false;

        if ( const auto* ftype = f->type()->type()->tryAs<type::Function>();
             ftype && (ftype->callingConvention() == type::function::CallingConvention::Extern ||
                       ftype->callingConvention() == type::function::CallingConvention::ExternNoSuspend) )
            return false;

        if ( f->isPublic() && options().public_api_mode == Options::PublicAPIMode::Strict )
            return false;

        return true;
    }

    // Static helper functions that optimization passes may find useful.

    /**
     * Returns a global ID for a function or struct method declaration that's
     * suitable for use as an index into maps tracking per-function optimizer
     * state.
     *
     * This generally returns a function's canonical ID, but it follows any
     * linked prototypes, so that for a method, we get the canonical ID of the
     * method's field declaration, and for free standing functions, we get the
     * canonical ID of the prototype declaration if that exists. This way, the
     * ID will be consistent no matter if this method gets called for a
     * function's implementation or prototype.
     *
     * Generally, when indexing state by function, prefer this over both
     * `Declaration::canonicalID()` (which is different for prototypes and
     * implementations) and `Declaration::fullyQualifiedID()` (which is not
     * globally unique across modules; separate functions can have the same
     * fully qualified ID).
     *
     * @param decl a function or struct-field declaration
     * @return the indexing ID
     */
    ID functionID(const Declaration* decl) const {
        if ( const auto* f = decl->tryAs<declaration::Function>() ) {
            if ( const auto* prototype = context()->lookup(f->linkedPrototypeIndex()) )
                return prototype->canonicalID();
            else
                return f->canonicalID();
        }
        else
            return decl->canonicalID();
    }

    /**
     * Provides the enclosing function of this node, if any. This standardizes
     * field inline functions and function declarations.
     *
     * @param node the node, possibly within a function
     * @return a tuple consisting of the function which encloses the node and
     * its ID as returned by `functionID()`; or `std::nullopt` if the node is
     * not within a function
     */
    std::optional<std::tuple<Function*, ID>> enclosingFunction(const Node* n) const {
        for ( const auto* current = n->parent(); current; current = current->parent() ) {
            if ( const auto* fn_decl = current->tryAs<declaration::Function>() )
                return std::tuple(fn_decl->function(), functionID(fn_decl));
            else if ( const auto* field = current->tryAs<declaration::Field>(); field && field->inlineFunction() )
                return std::tuple(field->inlineFunction(), functionID(field));
        }

        return {};
    }

    /**
     * Returns true if the given ID names a feature flag.
     *
     * @param id the ID to check
     */
    // FIXME(bbannier): drop `%`?
    static bool isFeatureFlag(const ID& id) { return util::startsWith(id.local(), HILTI_INTERNAL_ID("feat%")); }

    /**
     * Extracts tuple `(id, feature)` from a feature constant ID.
     *
     * @param feature_constant the feature constant ID
     */
    static std::optional<std::pair<ID, std::string>> idFeatureFromConstant(const ID& feature_constant);

private:
    // Executes one turn of a single optimization pass, updating AST state
    // afterwards as needed.
    bool _runPass(const optimizer::PassInfo& pinfo, unsigned int round);

    // Dumps node and source code representations of the current AST to files
    // for debugging.
    void _dumpAST(ASTContext* ctx, std::string_view fname, std::string_view header);

    Builder* _builder;
    optimizer::ASTState _state;
    std::unordered_set<const declaration::Type*> _exported_types;
};

} // namespace hilti::detail

enableEnumClassBitmask(hilti::detail::optimizer::Guarantees); // must be in global scope
