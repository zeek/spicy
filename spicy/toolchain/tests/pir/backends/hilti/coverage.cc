// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <doctest/doctest.h>

#include <spicy/compiler/detail/pir/backends/hilti/coverage.h>
#include <spicy/compiler/detail/pir/ir/builder.h>
#include <spicy/compiler/detail/pir/ir/verifier.h>

#include "../../one-byte.h"

using namespace spicy::detail::pir;
using namespace spicy::detail::pir::ir;
using namespace spicy::detail::pir::backend::hilti;

TEST_SUITE_BEGIN("PIR HILTI backend coverage");

TEST_CASE("two same-named units in different roots are each supported") {
    Package package;
    auto builder = package.builder();
    auto unit_a = builder.createUnitDecl("Same");
    auto field_a = builder.createFieldDecl(unit_a, "value", builder.uint8Type());
    auto unit_b = builder.createUnitDecl("Same");
    auto field_b = builder.createFieldDecl(unit_b, "value", builder.uint8Type());

    auto build_root = [&](TypeDeclId unit, DeclId field) {
        auto fn = builder.createParserFunction(unit);
        auto block = builder.createBlock(package.function(fn).root_region);
        auto state0 = builder.addArgument(fn, block, 0);
        auto unit0 = builder.addUnitCreate(block, unit);
        auto read = builder.addReadInteger(block,
                                           state0,
                                           ReadIntegerPayload{
                                               .width = 8,
                                               .signedness = Signedness::Unsigned,
                                               .byte_order = ByteOrder::Network,
                                           });
        auto state1 = builder.addTupleGet(block, read, 0);
        auto value = builder.addTupleGet(block, read, 1);
        auto unit1 = builder.addPublishField(block, unit0, value, field);
        builder.addParserFinish(block, state1, unit1);
        builder.addParserRoot(unit, fn);
    };

    build_root(unit_a, field_a);
    build_root(unit_b, field_b);

    REQUIRE(verify(package).empty());
    CHECK(checkCoverage(package).empty());
}

TEST_CASE("a package with a procedural function alongside a parser root is unsupported as a whole") {
    auto sample = spicy::detail::pir::test::makeOneByteParser();
    auto builder = sample.package.builder();
    builder.createFunction("procedural", builder.voidType());

    auto features = checkCoverage(sample.package);
    REQUIRE_FALSE(features.empty());
}

TEST_CASE("a published vector of tuples is unsupported as storage") {
    Package package;
    auto builder = package.builder();
    auto unit = builder.createUnitDecl("Tuples");
    auto element = builder.tupleType({builder.uint8Type(), builder.uint8Type()});
    auto field = builder.createFieldDecl(unit, "items", builder.vectorType(element));
    auto fn = builder.createParserFunction(unit);
    auto block = builder.createBlock(package.function(fn).root_region);
    auto state = builder.addArgument(fn, block, 0);
    auto root = builder.addUnitCreate(block, unit);
    auto items = builder.addVectorEmpty(block, element);
    auto completed = builder.addPublishField(block, root, items, field);
    builder.addParserFinish(block, state, completed);
    builder.addParserRoot(unit, fn);

    REQUIRE(verify(package).empty());
    CHECK_FALSE(checkCoverage(package).empty());
}

TEST_SUITE_END();

namespace {

// A public function that returns the value of a zero-argument accessor with the given result type.
ForeignFunctionId makeAccessorRoot(Package& package, bool unsigned_result = true) {
    auto builder = package.builder();
    auto result = unsigned_result ? builder.uint64Type() : builder.int64Type();
    auto accessor = builder.createTargetForeignFunction("linked_artifact_scope", {}, result);
    auto fn = builder.createFunction("scope_user", result);
    auto block = builder.createBlock(package.function(fn).root_region);
    builder.addReturn(block, builder.addOpaqueOp(block, accessor, {}));
    builder.addFunctionRoot(fn);
    return accessor;
}

} // namespace

TEST_CASE("a foreign accessor with a matching target binding is supported") {
    Package package;
    auto accessor = makeAccessorRoot(package);

    REQUIRE(verify(package).empty());
    CHECK(checkCoverage(package, {{.function = accessor, .kind = TargetBindingKind::LinkedArtifactScope}}).empty());
}

TEST_CASE("a function that the target provides is unsupported without a binding for it") {
    Package package;
    makeAccessorRoot(package);

    REQUIRE(verify(package).empty());
    CHECK_FALSE(checkCoverage(package).empty());
}

TEST_CASE("a native function cannot be bound to the target") {
    Package package;
    auto builder = package.builder();
    auto symbol = builder.createForeignFunction("symbol", "::symbol", {}, builder.uint64Type());
    auto fn = builder.createFunction("native_user", builder.uint64Type());
    auto block = builder.createBlock(package.function(fn).root_region);
    builder.addReturn(block, builder.addOpaqueOp(block, symbol, {}));
    builder.addFunctionRoot(fn);

    REQUIRE(verify(package).empty());
    CHECK(checkCoverage(package).empty());
    CHECK_FALSE(checkCoverage(package, {{.function = symbol, .kind = TargetBindingKind::LinkedArtifactScope}}).empty());
}

TEST_CASE("a target binding that does not match its declaration is unsupported") {
    Package package;
    auto accessor = makeAccessorRoot(package, false);
    REQUIRE(verify(package).empty());

    CHECK_FALSE(
        checkCoverage(package, {{.function = accessor, .kind = TargetBindingKind::LinkedArtifactScope}}).empty());

    Package good;
    auto good_accessor = makeAccessorRoot(good);
    CHECK_FALSE(
        checkCoverage(good, {{.function = ForeignFunctionId{7}, .kind = TargetBindingKind::LinkedArtifactScope}})
            .empty());
    CHECK_FALSE(checkCoverage(good,
                              {{.function = good_accessor, .kind = TargetBindingKind::LinkedArtifactScope},
                               {.function = good_accessor, .kind = TargetBindingKind::LinkedArtifactScope}})
                    .empty());
}

TEST_CASE("a parameter that the HILTI backend cannot pass is unsupported") {
    Package package;
    auto builder = package.builder();
    auto vector = builder.vectorType(builder.int64Type());
    auto fn = builder.createFunction("takes_vector", {Parameter(vector, ParameterMode::Take)}, builder.voidType());
    auto block = builder.createBlock(package.function(fn).root_region);
    builder.addArgument(fn, block, 0);
    builder.addReturnVoid(block);
    builder.addFunctionRoot(fn);

    REQUIRE(verify(package).empty());
    CHECK_FALSE(checkCoverage(package).empty());
}

TEST_CASE("an ordinary function root with an opaque signature whose lifecycle is undeclared is unsupported") {
    Package package;
    auto builder = package.builder();
    OpaqueTypeInfo info;
    info.cxx_name = "::Handle";
    auto handle = builder.opaqueType(builder.createOpaqueTypeDecl("Handle", info));
    auto fn = builder.createFunction("passthrough", {handle}, handle);
    auto block = builder.createBlock(package.function(fn).root_region);
    builder.addReturn(block, builder.addArgument(fn, block, 0));
    builder.addFunctionRoot(fn);

    CHECK_FALSE(checkCoverage(package).empty());
}

TEST_CASE("branches that rejoin, including past an early return, are supported and crossing ones are not") {
    // `closes_after_return` joins its arms at the block after the inner return; `crossing` reaches the same two
    // returning blocks from both arms.
    auto build = [](const char* shape) {
        Package package;
        auto builder = package.builder();
        auto fn = builder.createFunction("pick", {builder.boolType()}, builder.int64Type());
        auto region = package.function(fn).root_region;
        auto b0 = builder.createBlock(region);
        auto b1 = builder.createBlock(region);
        auto b2 = builder.createBlock(region);
        auto b3 = builder.createBlock(region);
        auto b4 = builder.createBlock(region);
        auto flag = builder.addArgument(fn, b0, 0);
        builder.addBranch(b0, flag, b1, b2);
        std::string_view name = shape;
        if ( name == "diamond" ) {
            builder.addJump(b1, b3);
            builder.addJump(b2, b3);
            builder.addJump(b3, b4);
            builder.addReturn(b4, builder.addIntConstant(b4, builder.int64Type(), 2));
        }
        else if ( name == "closes_after_return" ) {
            builder.addBranch(b1, flag, b3, b4);
            builder.addJump(b2, b4);
            builder.addReturn(b3, builder.addIntConstant(b3, builder.int64Type(), 1));
            builder.addReturn(b4, builder.addIntConstant(b4, builder.int64Type(), 2));
        }
        else {
            builder.addBranch(b1, flag, b3, b4);
            builder.addBranch(b2, flag, b3, b4);
            builder.addReturn(b3, builder.addIntConstant(b3, builder.int64Type(), 1));
            builder.addReturn(b4, builder.addIntConstant(b4, builder.int64Type(), 2));
        }
        builder.addFunctionRoot(fn);
        return package;
    };

    for ( const char* shape : {"diamond", "closes_after_return"} ) {
        auto package = build(shape);
        CHECK(verify(package).empty());
        CHECK(checkCoverage(package).empty());
    }

    // Shared tails need no structure, since the backend emits gotos.
    auto crossing = build("crossing");
    CHECK(verify(crossing).empty());
    CHECK(checkCoverage(crossing).empty());
}
