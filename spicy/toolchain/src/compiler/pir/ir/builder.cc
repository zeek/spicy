// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <algorithm>
#include <cassert>
#include <utility>

#include <hilti/base/logger.h>

#include <spicy/compiler/detail/pir/ir/builder.h>

namespace spicy::detail::pir::ir {

TypeId Builder::integerType(uint8_t width, Signedness signedness) {
    const IntegerType integer{.width = width, .signedness = signedness};
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Integer && t.integer == integer )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Integer, .integer = integer});
}

TypeId Builder::uint8Type() { return integerType(8, Signedness::Unsigned); }

TypeId Builder::uint64Type() { return integerType(64, Signedness::Unsigned); }

TypeId Builder::bytesType() {
    if ( ! _package._bytes_type.isSet() )
        _package._bytes_type = _package._types.add(Type{.kind = TypeKind::Bytes});
    return _package._bytes_type;
}

TypeId Builder::boolType() {
    if ( ! _package._bool_type.isSet() )
        _package._bool_type = _package._types.add(Type{.kind = TypeKind::Bool});
    return _package._bool_type;
}

TypeId Builder::stringType() {
    if ( ! _package._string_type.isSet() )
        _package._string_type = _package._types.add(Type{.kind = TypeKind::String});
    return _package._string_type;
}

TypeId Builder::parserStateType() {
    if ( ! _package._parser_state_type.isSet() )
        _package._parser_state_type = _package._types.add(Type{.kind = TypeKind::ParserState});
    return _package._parser_state_type;
}

TypeId Builder::unitType(TypeDeclId decl) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Unit && t.declaration == decl )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Unit, .declaration = decl});
}

TypeId Builder::opaqueType(TypeDeclId decl) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Opaque && t.declaration == decl )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Opaque, .declaration = decl});
}

TypeId Builder::tupleType(std::vector<TypeId> elements) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Tuple && t.type_arguments == elements )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Tuple, .type_arguments = std::move(elements)});
}

TypeId Builder::placeType(TypeId element) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Place && t.type_arguments == std::vector<TypeId>{element} )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Place, .type_arguments = {element}});
}

TypeId Builder::vectorType(TypeId element) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Vector && t.type_arguments == std::vector<TypeId>{element} )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Vector, .type_arguments = {element}});
}

TypeDeclId Builder::createUnitDecl(std::string name, SourceSpanId span) {
    return _package._type_decls.add(TypeDecl{.kind = TypeDeclKind::Unit, .name = std::move(name), .span = span});
}

DeclId Builder::createFieldDecl(TypeDeclId unit, std::string name, TypeId type, SourceSpanId span) {
    auto id = _package._declarations.add(Declaration{
        .kind = DeclKind::Field,
        .owner = unit,
        .name = std::move(name),
        .type = type,
        .span = span,
    });
    _package._type_decls.get(unit).fields.push_back(id);
    return id;
}

DeclId Builder::createFieldDeclForTesting(TypeDeclId owner, std::string name, TypeId type, SourceSpanId span) {
    return _package._declarations.add(Declaration{
        .kind = DeclKind::Field,
        .owner = owner,
        .name = std::move(name),
        .type = type,
        .span = span,
    });
}

void Builder::appendFieldForTesting(TypeDeclId owner, DeclId field) {
    _package._type_decls.get(owner).fields.push_back(field);
}

TypeDeclId Builder::createOpaqueTypeDecl(std::string name, OpaqueTypeInfo info, SourceSpanId span) {
    return _package._type_decls.add(
        TypeDecl{.kind = TypeDeclKind::Opaque, .name = std::move(name), .opaque = std::move(info), .span = span});
}

ForeignFunctionId Builder::createForeignFunction(std::string name,
                                                 std::string cxx_name,
                                                 std::vector<ForeignParameter> parameters,
                                                 TypeId result_type,
                                                 SourceSpanId span,
                                                 bool have_prototype) {
    return _package._foreign_functions.add(ForeignFunction{
        .name = std::move(name),
        .cxx_name = std::move(cxx_name),
        .parameters = std::move(parameters),
        .result_type = result_type,
        .have_prototype = have_prototype,
        .span = span,
    });
}

ForeignFunctionId Builder::createTargetForeignFunction(std::string name,
                                                       std::vector<ForeignParameter> parameters,
                                                       TypeId result_type,
                                                       SourceSpanId span) {
    return _package._foreign_functions.add(ForeignFunction{
        .name = std::move(name),
        .target_provided = true,
        .parameters = std::move(parameters),
        .result_type = result_type,
        .span = span,
    });
}

void Builder::addParserRoot(TypeDeclId unit,
                            FunctionId function,
                            std::string name,
                            std::optional<ContextIdentity> context) {
    _package._parser_roots.push_back(
        ParserRoot{.unit = unit, .function = function, .name = std::move(name), .context = std::move(context)});
}

void Builder::addFunctionRoot(FunctionId function) { _package._function_roots.push_back(function); }

GlobalId Builder::createGlobal(std::string name, TypeId type, SourceSpanId span) {
    return _package._globals.add(Global{
        .name = std::move(name),
        .type = type,
        .initializer = {},
        .span = span,
    });
}

void Builder::setGlobalInitializer(GlobalId global, FunctionId initializer) {
    _package._globals.get(global).initializer = initializer;
}

RegExpId Builder::internRegExp(std::vector<RegExpPattern> patterns, bool no_sub, SourceSpanId span) {
    for ( size_t i = 0; i < _package._regexps.size(); ++i ) {
        auto id = RegExpId{static_cast<uint32_t>(i)};
        const auto& existing = _package._regexps.get(id);
        if ( existing.no_sub == no_sub && existing.patterns == patterns )
            return id;
    }

    return _package._regexps.add(RegExpDecl{.patterns = std::move(patterns), .no_sub = no_sub, .span = span});
}

void Builder::addInitializer(InitPhase phase, FunctionId function) {
    _package._initializers.push_back(Initializer{.phase = phase, .function = function});
}

void Builder::addCxxInclude(std::string header) {
    auto& includes = _package._cxx_includes;
    if ( std::ranges::find(includes, header) == includes.end() )
        includes.push_back(std::move(header));
}

FunctionId Builder::createFunction(std::string name, TypeId result_type, SourceSpanId span) {
    return createFunction(std::move(name), {}, result_type, span);
}

FunctionId Builder::createFunction(std::string name,
                                   std::vector<Parameter> parameters,
                                   TypeId result_type,
                                   SourceSpanId span) {
    auto root_region = createRegion();
    return _package._functions.add(Function{
        .name = std::move(name),
        .result_type = result_type,
        .root_region = root_region,
        .signature = ProcedureSignature{std::move(parameters)},
        .span = span,
    });
}

FunctionId Builder::createParserFunction(TypeDeclId unit, SourceSpanId span, TypeId context) {
    if ( ! _package.isValid(unit) || _package.typeDecl(unit).kind != TypeDeclKind::Unit )
        hilti::logger().internalError("a PIR parser requires a unit declaration");

    if ( context.isSet() && (! _package.isValid(context) || _package.type(context).kind != TypeKind::Tuple) )
        hilti::logger().internalError("a PIR parser context must be a tuple");

    auto state = parserStateType();
    auto result = unitType(unit);
    auto context_place = context.isSet() ? placeType(context) : TypeId{};
    auto root_region = createRegion();
    return _package._functions.add(Function{
        .result_type = result,
        .root_region = root_region,
        .signature = ParserSignature(unit, state, context, context_place),
        .span = span,
    });
}

RegionId Builder::createRegion() { return _package._regions.add(Region{}); }

BlockId Builder::createBlock(RegionId region) {
    auto id = _package._blocks.add(Block{});
    _package._regions.get(region).blocks.push_back(id);
    return id;
}

InstId Builder::addInst(BlockId block,
                        Opcode opcode,
                        std::vector<InstId> args,
                        InstPayload payload,
                        SourceSpanId span,
                        TypeId type_hint) {
    auto result = _package.checkedResultType(opcode, args, payload, type_hint);
    return insertInst({.opcode = opcode,
                       .result_type = result,
                       .args = std::move(args),
                       .parent = block,
                       .payload = std::move(payload),
                       .span = span});
}

InstId Builder::addInstForTesting(BlockId block,
                                  Opcode opcode,
                                  std::vector<InstId> args,
                                  TypeId result_type,
                                  InstPayload payload,
                                  SourceSpanId span) {
    return insertInst({.opcode = opcode,
                       .result_type = result_type,
                       .args = std::move(args),
                       .parent = block,
                       .payload = std::move(payload),
                       .span = span});
}

InstId Builder::insertInst(Inst inst) {
    auto& block = _package._blocks.get(inst.parent);
    if ( block.terminator.isSet() )
        hilti::logger().internalError("cannot append an instruction to a terminated PIR block");

    if ( inst.opcode == Opcode::Argument || inst.opcode == Opcode::RegionArgument )
        hilti::logger().internalError("PIR parameters belong to the block signature");

    bool terminator = schemaFor(inst.opcode).is_terminator;
    auto id = _package._instructions.add(std::move(inst));
    if ( terminator )
        block.terminator = id;
    else
        block.insts.push_back(id);

    return id;
}

InstId Builder::addIntConstant(BlockId block, TypeId type, uint64_t bits, SourceSpanId span) {
    return addInst(block, Opcode::IntConstant, {}, InstPayload(IntegerLiteral{bits}), span, type);
}

InstId Builder::addExpectBytes(BlockId block, InstId state, std::string literal, SourceSpanId span) {
    return addInst(block, Opcode::ExpectBytes, {state}, InstPayload(BytesLiteral{std::move(literal)}), span);
}

InstId Builder::addMatchRegExp(BlockId block, InstId state, RegExpId regexp, SourceSpanId span) {
    return addInst(block, Opcode::MatchRegExp, {state}, InstPayload(RegExpPayload{regexp}), span);
}

InstId Builder::addScanBytes(BlockId block, InstId state, ScanBytesPayload payload, SourceSpanId span) {
    return addInst(block, Opcode::ScanBytes, {state}, InstPayload(payload), span);
}

InstId Builder::addPeekLiterals(BlockId block, InstId state, std::vector<std::string> literals, SourceSpanId span) {
    return addInst(block, Opcode::PeekLiterals, {state}, InstPayload(LiteralSetPayload{std::move(literals)}), span);
}

InstId Builder::addOffset(BlockId block, InstId state, SourceSpanId span) {
    return addInst(block, Opcode::Offset, {state}, {}, span);
}

InstId Builder::addRequireProgress(BlockId block, InstId state, InstId offset, SourceSpanId span) {
    return addInst(block, Opcode::RequireProgress, {state, offset}, {}, span);
}

InstId Builder::addFail(BlockId block, InstId state, InstId description, SourceSpanId span) {
    return addInst(block, Opcode::Fail, {state, description}, {}, span);
}

InstId Builder::addSwitch(BlockId block, InstId value, SwitchPayload payload, SourceSpanId span) {
    return addInst(block, Opcode::Switch, {value}, InstPayload(std::move(payload)), span);
}

InstId Builder::addPhi(BlockId block, TypeId type, SourceSpanId span) {
    return addInst(block, Opcode::Phi, {}, {}, span, type);
}

InstId Builder::addUpsilon(BlockId block, InstId value, InstId phi, SourceSpanId span) {
    return addInst(block, Opcode::Upsilon, {value}, InstPayload(UpsilonPayload{phi}), span);
}

InstId Builder::addConvert(BlockId block, InstId value, TypeId type, ConversionRule rule, SourceSpanId span) {
    return addInst(block, Opcode::Convert, {value}, InstPayload(ConversionPayload{rule}), span, type);
}

InstId Builder::addAdd(BlockId block, InstId lhs, InstId rhs, SourceSpanId span) {
    return addInst(block, Opcode::Add, {lhs, rhs}, {}, span);
}

InstId Builder::addReturn(BlockId block, InstId value, SourceSpanId span) {
    return addInst(block, Opcode::Return, {value}, {}, span);
}

InstId Builder::addReturnVoid(BlockId block, SourceSpanId span) {
    return addInst(block, Opcode::Return, {}, {}, span);
}

InstId Builder::addBlockParameter(BlockId block_id, Opcode opcode, TypeId type, SourceSpanId span) {
    auto& block = _package._blocks.get(block_id);
    if ( ! block.insts.empty() || block.terminator.isSet() )
        hilti::logger().internalError("PIR block parameters must be declared before its body");

    auto index = static_cast<uint32_t>(block.parameters.size());
    auto id = _package._instructions.add(Inst{
        .opcode = opcode,
        .result_type = type,
        .parent = block_id,
        .payload = ArgumentPayload{index},
        .span = span,
    });
    block.parameters.push_back(id);
    return id;
}

InstId Builder::addArgument(FunctionId function, BlockId block, uint32_t index, SourceSpanId span) {
    const auto& fn = _package.function(function);
    const auto& blocks = _package.region(fn.root_region).blocks;
    if ( blocks.empty() || blocks.front() != block )
        hilti::logger().internalError("PIR function parameters belong to the entry block");

    auto parameters = fn.parameters();
    if ( index >= parameters.size() || index != _package.block(block).parameters.size() )
        hilti::logger().internalError("PIR function parameters must be bound once in signature order");

    return addBlockParameter(block, Opcode::Argument, parameters[index].type, span);
}

InstId Builder::addUnitCreate(BlockId block, TypeDeclId unit, SourceSpanId span) {
    return addInst(block, Opcode::UnitCreate, {}, InstPayload(UnitPayload{unit}), span);
}

InstId Builder::addReadInteger(BlockId block, InstId state, ReadIntegerPayload payload, SourceSpanId span) {
    return addInst(block, Opcode::ReadInteger, {state}, InstPayload(payload), span);
}

InstId Builder::addTupleGet(BlockId block, InstId tuple_value, uint32_t index, SourceSpanId span) {
    return addInst(block, Opcode::TupleGet, {tuple_value}, InstPayload(TupleGetPayload{index}), span);
}

InstId Builder::addPublishField(BlockId block, InstId unit_value, InstId value, DeclId field, SourceSpanId span) {
    return addInst(block, Opcode::PublishField, {unit_value, value}, InstPayload(FieldPayload{field}), span);
}

InstId Builder::addParserFinish(BlockId block, InstId state, InstId unit_value, SourceSpanId span) {
    return addInst(block, Opcode::Finish, {state, unit_value}, {}, span);
}

InstId Builder::addRegionArgument(BlockId block, InstId carried, SourceSpanId span) {
    const auto in_function_body = [&](const Function& fn) {
        const auto& blocks = _package.region(fn.root_region).blocks;
        return std::ranges::find(blocks, block) != blocks.end();
    };
    if ( std::ranges::any_of(_package.functions(), in_function_body) )
        hilti::logger().internalError("PIR region parameters belong to a nested region");

    return addBlockParameter(block, Opcode::RegionArgument, _package.inst(carried).result_type, span);
}

InstId Builder::addYield(BlockId block, std::vector<InstId> values, SourceSpanId span) {
    return addInst(block, Opcode::Yield, std::move(values), {}, span);
}

InstId Builder::addVectorEmpty(BlockId block, TypeId element, SourceSpanId span) {
    return addInst(block, Opcode::VectorEmpty, {}, {}, span, vectorType(element));
}

TypeId Builder::setType(TypeId element) {
    for ( size_t i = 0; i < _package._types.size(); ++i ) {
        auto id = TypeId{static_cast<uint32_t>(i)};
        const auto& t = _package._types.get(id);
        if ( t.kind == TypeKind::Set && t.type_arguments == std::vector<TypeId>{element} )
            return id;
    }

    return _package._types.add(Type{.kind = TypeKind::Set, .type_arguments = {element}});
}

InstId Builder::addSetEmpty(BlockId block, TypeId element, SourceSpanId span) {
    return addInst(block, Opcode::SetEmpty, {}, {}, span, setType(element));
}

InstId Builder::addSetInsert(BlockId block, InstId set, InstId value, SourceSpanId span) {
    return addInst(block, Opcode::SetInsert, {set, value}, {}, span);
}

InstId Builder::addVectorAppend(BlockId block, InstId vector, InstId value, SourceSpanId span) {
    return addInst(block, Opcode::VectorAppend, {vector, value}, {}, span);
}

InstId Builder::addEnterBound(BlockId block, InstId state, InstId length, SourceSpanId span) {
    return addInst(block, Opcode::EnterBound, {state, length}, {}, span);
}

InstId Builder::addLeaveBound(BlockId block, InstId state, SourceSpanId span) {
    return addInst(block, Opcode::LeaveBound, {state}, {}, span);
}

InstId Builder::addReleaseInput(BlockId block, InstId state, SourceSpanId span) {
    return addInst(block, Opcode::ReleaseInput, {state}, {}, span);
}

InstId Builder::addRepeatToBound(BlockId block, std::vector<InstId> carried, RegionId body, SourceSpanId span) {
    if ( _package.isValid(body) ) {
        const auto& region = _package.region(body);
        if ( std::ranges::any_of(_package.functions(), [body](const Function& fn) { return fn.root_region == body; }) )
            hilti::logger().internalError("a PIR loop cannot own a function body");

        if ( region.blocks.size() == 1 ) {
            const auto& signature = _package.block(region.blocks.front());
            if ( ! signature.terminator.isSet() || signature.parameters.size() != carried.size() )
                hilti::logger().internalError("a PIR loop body must bind the carried values and have a terminator");

            for ( size_t i = 0; i < carried.size(); ++i )
                if ( _package.inst(signature.parameters[i]).result_type != _package.inst(carried[i]).result_type )
                    hilti::logger().internalError("a PIR loop parameter must match the type of its carried value");
        }
    }

    auto id = addInst(block, Opcode::RepeatToBound, std::move(carried), {}, span);
    _package._instructions.get(id).regions.push_back(body);
    return id;
}

InstId Builder::addParseSubunit(BlockId block, InstId state, FunctionId child, SourceSpanId span) {
    return addInst(block, Opcode::ParseSubunit, {state}, InstPayload(FunctionPayload{child}), span);
}

InstId Builder::addOpaqueOp(BlockId block, ForeignFunctionId function, std::vector<InstId> args, SourceSpanId span) {
    return addInst(block, Opcode::OpaqueOp, std::move(args), InstPayload(ForeignFunctionPayload{function}), span);
}

InstId Builder::addCall(BlockId block, FunctionId function, std::vector<InstId> args, SourceSpanId span) {
    return addInst(block, Opcode::Call, std::move(args), InstPayload(FunctionPayload{function}), span);
}

InstId Builder::addTuple(BlockId block, std::vector<InstId> elements, SourceSpanId span) {
    return addInst(block, Opcode::Tuple, std::move(elements), {}, span);
}

InstId Builder::addBoolConstant(BlockId block, bool value, SourceSpanId span) {
    return addInst(block, Opcode::BoolConstant, {}, InstPayload(BoolLiteral{value}), span);
}

InstId Builder::addStringConstant(BlockId block, std::string value, SourceSpanId span) {
    return addInst(block, Opcode::StringConstant, {}, InstPayload(StringLiteral{std::move(value)}), span);
}

InstId Builder::addBytesConstant(BlockId block, std::string value, SourceSpanId span) {
    return addInst(block, Opcode::BytesConstant, {}, InstPayload(BytesLiteral{std::move(value)}), span);
}

InstId Builder::addLocalPlace(BlockId block, InstId initial, SourceSpanId span) {
    return addInst(block, Opcode::LocalPlace, {initial}, {}, span);
}

InstId Builder::addFieldPlace(BlockId block, InstId unit_value, DeclId field, SourceSpanId span) {
    return addInst(block, Opcode::FieldPlace, {unit_value}, InstPayload(FieldPayload{field}), span);
}

InstId Builder::addGlobalPlace(BlockId block, GlobalId global, SourceSpanId span) {
    return addInst(block, Opcode::GlobalPlace, {}, InstPayload(GlobalPayload{global}), span);
}

InstId Builder::addForeignConstant(BlockId block, TypeId type, std::string spelling, SourceSpanId span) {
    return addInst(block, Opcode::ForeignConstant, {}, InstPayload(StringLiteral{std::move(spelling)}), span, type);
}

InstId Builder::addPortConstant(BlockId block, TypeId type, PortLiteral value, SourceSpanId span) {
    return addInst(block, Opcode::PortConstant, {}, InstPayload(value), span, type);
}

InstId Builder::addLoad(BlockId block, InstId place, SourceSpanId span) {
    return addInst(block, Opcode::Load, {place}, {}, span);
}

InstId Builder::addStore(BlockId block, InstId place, InstId value, SourceSpanId span) {
    return addInst(block, Opcode::Store, {place, value}, {}, span);
}

InstId Builder::addEqual(BlockId block, InstId lhs, InstId rhs, SourceSpanId span) {
    return addInst(block, Opcode::Equal, {lhs, rhs}, {}, span);
}

InstId Builder::addBranch(BlockId block, InstId condition, BlockId then_block, BlockId else_block, SourceSpanId span) {
    return addInst(block, Opcode::Branch, {condition}, BranchPayload{.then_block = then_block, .else_block = else_block}, span);
}

InstId Builder::addJump(BlockId block, BlockId target, SourceSpanId span) {
    return addInst(block, Opcode::Jump, {}, JumpPayload{.target = target}, span);
}

InstId Builder::addReadBytes(BlockId block, InstId state, InstId length, SourceSpanId span) {
    return addInst(block, Opcode::ReadBytes, {state, length}, {}, span);
}

} // namespace spicy::detail::pir::ir
