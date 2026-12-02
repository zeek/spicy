// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <spicy/compiler/detail/pir/ir/id.h>
#include <spicy/compiler/detail/pir/ir/package.h>
#include <spicy/compiler/detail/pir/ir/source.h>

namespace spicy::detail::pir::ir {

class Builder {
public:
    explicit Builder(Package& package) : _package(package) {}

    TypeId voidType() const noexcept { return _package._void_type; }
    TypeId int64Type() const noexcept { return _package._int64_type; }

    /** Interns an integer type by width and signedness. Only `int64` exists before it is first requested. */
    TypeId integerType(uint8_t width, Signedness signedness);
    TypeId uint8Type();
    TypeId uint64Type();
    TypeId bytesType();
    /** Interns `parser.state` lazily so procedural-only packages keep stable type numbering. */
    TypeId parserStateType();
    TypeId boolType();
    TypeId stringType();

    /** Interns a nominal unit type structurally by `TypeDeclId`. */
    TypeId unitType(TypeDeclId decl);
    /** Interns an opaque value type nominally by `TypeDeclId`. */
    TypeId opaqueType(TypeDeclId decl);
    /** Interns a tuple type structurally by its element types. */
    TypeId tupleType(std::vector<TypeId> elements);
    TypeId vectorType(TypeId element);
    /** Interns a set type, whose elements are `element`. */
    TypeId setType(TypeId element);
    /** Interns a writable place holding `element`; places are never stored in other values. */
    TypeId placeType(TypeId element);

    /** Declares a nominal unit type; returns its identity. */
    TypeDeclId createUnitDecl(std::string name, SourceSpanId span = {});
    /** Declares a field owned by `unit`, appended in call order. */
    DeclId createFieldDecl(TypeDeclId unit, std::string name, TypeId type, SourceSpanId span = {});
    /** Declares a nominal opaque value type bound to the native type described by `info`. */
    TypeDeclId createOpaqueTypeDecl(std::string name, OpaqueTypeInfo info, SourceSpanId span = {});
    /** Declares a function implemented outside PIR and returns its identity. */
    /** Declares a foreign function that the target adapter implements, which therefore has no native symbol. */
    ForeignFunctionId createTargetForeignFunction(std::string name,
                                                  std::vector<ForeignParameter> parameters,
                                                  TypeId result_type,
                                                  SourceSpanId span = {});
    ForeignFunctionId createForeignFunction(std::string name,
                                            std::string cxx_name,
                                            std::vector<ForeignParameter> parameters,
                                            TypeId result_type,
                                            SourceSpanId span = {},
                                            bool have_prototype = false);

    /** Adds unchecked declaration content for verifier tests: does not append to `owner`'s fields. */
    FunctionId createParserFunctionForTesting(TypeDeclId unit, std::vector<Parameter> parameters, TypeId unit_type);
    DeclId createFieldDeclForTesting(TypeDeclId owner, std::string name, TypeId type, SourceSpanId span = {});
    /** Appends `field` to `owner`'s fields list again, for verifier tests of duplicate membership. */
    void appendFieldForTesting(TypeDeclId owner, DeclId field);

    /**
     * Declares a package-level variable of `type`. Its initializer is set by `setGlobalInitializer()`, which
     * the caller does once the initializer function exists, so that the variable can be referenced before then.
     */
    GlobalId createGlobal(std::string name, TypeId type, SourceSpanId span = {});
    void setGlobalInitializer(GlobalId global, FunctionId initializer);
    /**
     * Declares a regular expression of `patterns`, which must not be empty, or returns the existing declaration of
     * identical patterns and flags. The first declaration's `span` is kept.
     */
    RegExpId internRegExp(std::vector<RegExpPattern> patterns, bool no_sub, SourceSpanId span = {});
    /** Appends a module-level function to run at the given initialization phase. */
    void addInitializer(InitPhase phase, FunctionId function);
    /** Appends a selected parser implementation; call only once the function is complete. */
    void addParserRoot(TypeDeclId unit,
                       FunctionId function,
                       std::string name = {},
                       std::optional<ContextIdentity> context = {});
    /** Appends a selected public ordinary function; call only once the function is complete. */
    void addFunctionRoot(FunctionId function);
    /** Records a native header to include; repeated headers are ignored. */
    void addCxxInclude(std::string header);

    FunctionId createFunction(std::string name, TypeId result_type, SourceSpanId span = {});
    /** Creates an ordinary function whose parameters are `parameters`, in order. A bare type is a taken value. */
    FunctionId createFunction(std::string name,
                              std::vector<Parameter> parameters,
                              TypeId result_type,
                              SourceSpanId span = {});
    /** Creates a `FunctionKind::Parser` function whose one parameter is `state_type`. */
    /**
     * Creates a parser function. A parser that shares a `%context` instance with other parsers also takes a writable
     * borrow of the place that holds it, whose value type is `context`.
     */
    FunctionId createParserFunction(TypeDeclId unit,
                                    TypeId state_type,
                                    TypeId unit_type,
                                    SourceSpanId span = {},
                                    std::optional<TypeId> context = {});
    RegionId createRegion();
    BlockId createBlock(RegionId region);

    /** Adds unchecked IR for verifier tests. */
    InstId addInstForTesting(BlockId block,
                             Opcode opcode,
                             std::vector<InstId> args,
                             TypeId result_type,
                             InstPayload payload = {},
                             SourceSpanId span = {});

    /** Adds `core.int_constant` of the integer type `type`, holding `bits` as `IntegerLiteral` describes. */
    InstId addIntConstant(BlockId block, TypeId type, uint64_t bits, SourceSpanId span = {});
    /** Adds `core.convert` of `value` to `type` by `rule`. */
    InstId addConvert(BlockId block, InstId value, TypeId type, ConversionRule rule, SourceSpanId span = {});
    InstId addAdd(BlockId block, InstId lhs, InstId rhs, SourceSpanId span = {});
    InstId addReturn(BlockId block, InstId value, SourceSpanId span = {});
    /** Adds the `core.return` of a function with a `void` result, which carries no operand. */
    InstId addReturnVoid(BlockId block, SourceSpanId span = {});

    /**
     * Adds `core.argument` for parameter `index` of `function`; must be added in increasing
     * order, block-leading. The caller supplies `function` directly rather than this construction
     * helper rediscovering it by scanning every function for one whose region contains `block`.
     */
    InstId addArgument(FunctionId function, BlockId block, uint32_t index, SourceSpanId span = {});
    /** Adds `unit.create` for `unit`. */
    InstId addUnitCreate(BlockId block, TypeDeclId unit, SourceSpanId span = {});
    /** Adds `parser.read_integer` over `state`. */
    InstId addReadInteger(BlockId block, InstId state, ReadIntegerPayload payload, SourceSpanId span = {});
    /** Adds `core.tuple_get` selecting element `index` of `tuple_value`. */
    InstId addTupleGet(BlockId block, InstId tuple_value, uint32_t index, SourceSpanId span = {});
    /** Adds `unit.publish_field` writing `value` into `field` of `unit_value`. */
    InstId addPublishField(BlockId block, InstId unit_value, InstId value, DeclId field, SourceSpanId span = {});
    /** Adds the terminating `parser.finish` over `state` and `unit_value`. */
    InstId addParserFinish(BlockId block, InstId state, InstId unit_value, SourceSpanId span = {});
    InstId addRegionArgument(BlockId block, uint32_t index, TypeId type, SourceSpanId span = {});
    InstId addYield(BlockId block, std::vector<InstId> values, SourceSpanId span = {});
    InstId addVectorEmpty(BlockId block, TypeId element, SourceSpanId span = {});
    InstId addVectorAppend(BlockId block, InstId vector, InstId value, SourceSpanId span = {});
    /** Adds `core.set_empty` of `element`. */
    InstId addSetEmpty(BlockId block, TypeId element, SourceSpanId span = {});
    /** Adds `core.set_insert`, which adds `value` to `set` and yields the set. */
    InstId addSetInsert(BlockId block, InstId set, InstId value, SourceSpanId span = {});
    InstId addEnterBound(BlockId block, InstId state, InstId length, SourceSpanId span = {});
    InstId addLeaveBound(BlockId block, InstId state, SourceSpanId span = {});

    /**
     * Declares that input before the parser's current position is no longer needed, so the host may drop it. The
     * result is the state after the release; the position does not change. Values already extracted from the input
     * stay valid.
     */
    InstId addReleaseInput(BlockId block, InstId state, SourceSpanId span = {});
    InstId addRepeatToBound(BlockId block, std::vector<InstId> carried, RegionId body, SourceSpanId span = {});
    InstId addParseSubunit(BlockId block, InstId state, FunctionId child, SourceSpanId span = {});
    /** Adds `parser.read_bytes` of as many bytes as the `uint64` value `length`. */
    InstId addReadBytes(BlockId block, InstId state, InstId length, SourceSpanId span = {});
    /** Adds `opaque.op` calling `function` with `args`; its result type is the declaration's. */
    InstId addOpaqueOp(BlockId block, ForeignFunctionId function, std::vector<InstId> args, SourceSpanId span = {});
    /** Adds `core.call` calling `function` with `args`; its result type is the function's. */
    InstId addCall(BlockId block, FunctionId function, std::vector<InstId> args, SourceSpanId span = {});
    /** Adds `core.tuple` of `elements`, in order. */
    InstId addTuple(BlockId block, std::vector<InstId> elements, SourceSpanId span = {});
    InstId addBoolConstant(BlockId block, bool value, SourceSpanId span = {});
    InstId addStringConstant(BlockId block, std::string value, SourceSpanId span = {});
    InstId addBytesConstant(BlockId block, std::string value, SourceSpanId span = {});
    /** Adds `core.foreign_constant` naming a native constant `spelling` of the opaque type `type`. */
    InstId addForeignConstant(BlockId block, TypeId type, std::string spelling, SourceSpanId span = {});
    /** Adds `core.port_constant` holding a port of type `type`, which is the opaque native port type. */
    InstId addPortConstant(BlockId block, TypeId type, PortLiteral value, SourceSpanId span = {});
    /** Adds `core.global_place` addressing `global`, which stays valid for the whole program. */
    InstId addGlobalPlace(BlockId block, GlobalId global, SourceSpanId span = {});
    /** Adds `core.local_place` that holds a copy of `initial`, and returns the place. */
    InstId addLocalPlace(BlockId block, InstId initial, SourceSpanId span = {});
    /** Adds `unit.field_place` addressing `field` of `unit_value`, which stays valid only while the unit is. */
    InstId addFieldPlace(BlockId block, InstId unit_value, DeclId field, SourceSpanId span = {});
    /** Adds `core.load` reading the element stored in `place`. */
    InstId addLoad(BlockId block, InstId place, SourceSpanId span = {});
    /** Adds `core.store` writing `value` into `place`. */
    InstId addStore(BlockId block, InstId place, InstId value, SourceSpanId span = {});
    /** Adds `core.equal` comparing two values of the same comparable type. */
    InstId addEqual(BlockId block, InstId lhs, InstId rhs, SourceSpanId span = {});
    /** Adds the terminating `core.branch` on `condition`, transferring control to `then_block` or `else_block`. */
    InstId addBranch(BlockId block, InstId condition, BlockId then_block, BlockId else_block, SourceSpanId span = {});
    /** Adds `core.phi`, which reads a shadow of `type`. */
    InstId addPhi(BlockId block, TypeId type, SourceSpanId span = {});
    /** Adds `core.upsilon`, which writes `value` into the shadow of `phi`. */
    InstId addUpsilon(BlockId block, InstId value, InstId phi, SourceSpanId span = {});
    /** Adds the terminating `core.switch` on the integer `value`. */
    InstId addSwitch(BlockId block, InstId value, SwitchPayload payload, SourceSpanId span = {});
    /** Adds `parser.expect_bytes` of `literal` over `state`. */
    InstId addExpectBytes(BlockId block, InstId state, std::string literal, SourceSpanId span = {});
    /** Adds `parser.match_regexp` of `regexp` over `state`. */
    InstId addMatchRegExp(BlockId block, InstId state, RegExpId regexp, SourceSpanId span = {});
    /** Adds `parser.scan_bytes` of the run of bytes in `payload`'s set over `state`. */
    InstId addScanBytes(BlockId block, InstId state, ScanBytesPayload payload, SourceSpanId span = {});
    /** Adds `parser.peek_literals`, which tells which of `literals` the input of `state` starts with. */
    InstId addPeekLiterals(BlockId block, InstId state, std::vector<std::string> literals, SourceSpanId span = {});
    /** Adds `parser.offset`, the cursor's offset in `state`. */
    InstId addOffset(BlockId block, InstId state, SourceSpanId span = {});
    /** Adds `parser.require_progress`, which fails if `state` is still at `offset`. */
    InstId addRequireProgress(BlockId block, InstId state, InstId offset, SourceSpanId span = {});
    /** Adds the terminating `parser.fail` that consumes `state` and fails with the string `description`. */
    InstId addFail(BlockId block, InstId state, InstId description, SourceSpanId span = {});
    /** Adds the terminating `core.jump` to `target`. */
    InstId addJump(BlockId block, BlockId target, SourceSpanId span = {});

private:
    InstId addInst(BlockId block,
                   Opcode opcode,
                   std::vector<InstId> args,
                   InstPayload payload,
                   SourceSpanId span,
                   TypeId type_hint = {});
    InstId insertInst(Inst inst);

    Package& _package;
};

} // namespace spicy::detail::pir::ir
