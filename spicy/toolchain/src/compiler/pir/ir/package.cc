// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <algorithm>
#include <unordered_set>
#include <utility>

#include <hilti/base/logger.h>
#include <hilti/base/util.h>

#include <spicy/compiler/detail/pir/ir/builder.h>
#include <spicy/compiler/detail/pir/ir/package.h>

namespace spicy::detail::pir::ir {

Package::Package() {
    _void_type = _types.add(Type{.kind = TypeKind::Void});
    _int64_type =
        _types.add(Type{.kind = TypeKind::Integer, .integer = {.width = 64, .signedness = Signedness::Signed}});
}

Builder Package::builder() { return Builder(*this); }

TypeId Package::_checkedResultType(Opcode opcode,
                                   std::span<const InstId> args,
                                   const InstPayload& payload,
                                   TypeId type_hint) {
    const auto& schema = schemaFor(opcode);
    bool void_return = opcode == Opcode::Return && args.empty();
    bool valid_count = schema.variadic ? args.size() >= schema.operandCount() : args.size() == schema.operandCount();
    if ( (! valid_count && ! void_return) || payload.index() != schema.payload_index )
        hilti::logger().internalError("invalid operand count or payload for " + std::string(schema.spelling));

    auto operand_type = [&](size_t index) { return isValid(args[index]) ? inst(args[index]).result_type : TypeId{}; };
    auto b = builder();
    switch ( schema.result.kind ) {
        case ResultKind::Void: return voidType();
        case ResultKind::Bool: return b.boolType();
        case ResultKind::Bytes: return b.bytesType();
        case ResultKind::String: return b.stringType();
        case ResultKind::ParserState: return b.parserStateType();
        case ResultKind::Int64: return int64Type();
        case ResultKind::UInt64: return b.uint64Type();
        case ResultKind::StateAndBytes: return b.tupleType({b.parserStateType(), b.bytesType()});
        case ResultKind::FirstOperand: return operand_type(0);
        case ResultKind::TupleOfOperands: {
            std::vector<TypeId> elements;
            elements.reserve(args.size());
            for ( size_t i = 0; i < args.size(); ++i )
                elements.push_back(operand_type(i));

            return b.tupleType(std::move(elements));
        }
        case ResultKind::TupleElement:
        case ResultKind::PlaceElement: {
            auto type_id = operand_type(0);
            if ( ! isValid(type_id) )
                return {};

            const auto& operand = type(type_id);
            if ( schema.result.kind == ResultKind::PlaceElement )
                return operand.kind == TypeKind::Place && operand.type_arguments.size() == 1 ?
                           operand.type_arguments[0] :
                           TypeId{};

            auto index = std::get<TupleGetPayload>(payload).index;
            return operand.kind == TypeKind::Tuple && index < operand.type_arguments.size() ?
                       operand.type_arguments[index] :
                       TypeId{};
        }
        case ResultKind::ReadInteger: {
            const auto& read = std::get<ReadIntegerPayload>(payload);
            return b.tupleType(
                {b.parserStateType(), b.integerType(readIntegerValueWidth(read.width), read.signedness)});
        }
        case ResultKind::Call:
        case ResultKind::ParseSubunit: {
            auto id = std::get<FunctionPayload>(payload).function;
            if ( ! isValid(id) )
                return {};

            auto result = function(id).result_type;
            return schema.result.kind == ResultKind::Call ? result : b.tupleType({b.parserStateType(), result});
        }
        case ResultKind::ForeignCall: {
            auto id = std::get<ForeignFunctionPayload>(payload).function;
            return isValid(id) ? foreignFunction(id).result_type : TypeId{};
        }
        case ResultKind::Unit: {
            auto id = std::get<UnitPayload>(payload).unit;
            return isValid(id) ? b.unitType(id) : TypeId{};
        }
        case ResultKind::LocalPlace: return isValid(args[0]) ? b.placeType(operand_type(0)) : TypeId{};
        case ResultKind::FieldPlace: {
            auto id = std::get<FieldPayload>(payload).field;
            return isValid(id) ? b.placeType(declaration(id).type) : TypeId{};
        }
        case ResultKind::GlobalPlace: {
            auto id = std::get<GlobalPayload>(payload).global;
            return isValid(id) ? b.placeType(global(id).type) : TypeId{};
        }
        case ResultKind::Explicit:
            if ( schema.result.explicit_kind &&
                 (! isValid(type_hint) || type(type_hint).kind != *schema.result.explicit_kind) )
                hilti::logger().internalError("invalid explicit result type for " + std::string(schema.spelling));

            return type_hint;
    }

    hilti::util::cannotBeReached();
}

void Package::replaceInst(InstId id, Opcode opcode, std::vector<InstId> args, InstPayload payload) {
    auto& inst = _instructions.get(id);
    if ( opcode == Opcode::Argument || opcode == Opcode::RegionArgument || inst.opcode == Opcode::Argument ||
         inst.opcode == Opcode::RegionArgument || ! inst.regions.empty() )
        hilti::logger().internalError("cannot replace a PIR block parameter or region owner");

    if ( schemaFor(opcode).is_terminator != schemaFor(inst.opcode).is_terminator )
        hilti::logger().internalError("cannot change whether a PIR instruction is a terminator");

    if ( _checkedResultType(opcode, args, payload, inst.result_type) != inst.result_type )
        hilti::logger().internalError("replacement changes the result type of a PIR instruction");

    inst.opcode = opcode;
    inst.args = std::move(args);
    inst.payload = std::move(payload);
}

void Package::eraseBlock(RegionId region, BlockId block) {
    auto& blocks = _regions.get(region).blocks;
    std::erase(blocks, block);
    _erased_blocks.insert(block.index);
    for ( auto id : _blocks.get(block).instructions() ) {
        _erased_insts.insert(id.index);
        for ( auto child : _instructions.get(id).regions ) {
            for ( auto child_block : std::vector<BlockId>(_regions.get(child).blocks) )
                eraseBlock(child, child_block);
            _erased_regions.insert(child.index);
        }
    }
    _blocks.get(block) = Block{};
}

void Package::eraseInst(InstId id) {
    auto& inst = _instructions.get(id);
    if ( schemaFor(inst.opcode).is_terminator || ! inst.regions.empty() || inst.opcode == Opcode::Argument ||
         inst.opcode == Opcode::RegionArgument )
        hilti::logger().internalError("cannot erase a PIR terminator, block parameter, or region owner");

    std::erase(_blocks.get(inst.parent).insts, id);
    _erased_insts.insert(id.index);
}

namespace {

ValueDiscipline typeDiscipline(const Package& package, TypeId id, std::unordered_set<uint32_t>& visiting) {
    if ( ! package.isValid(id) )
        return ValueDiscipline::Copyable;

    if ( ! visiting.insert(id.index).second )
        return ValueDiscipline::Copyable;

    const auto& type = package.type(id);
    if ( typeKindDiscipline(type.kind) == ValueDiscipline::Affine )
        return ValueDiscipline::Affine;

    if ( type.kind == TypeKind::Tuple )
        for ( auto element : type.type_arguments )
            if ( typeDiscipline(package, element, visiting) == ValueDiscipline::Affine )
                return ValueDiscipline::Affine;

    visiting.erase(id.index);
    return ValueDiscipline::Copyable;
}

} // namespace

ValueDiscipline typeDiscipline(const Package& package, TypeId id) {
    std::unordered_set<uint32_t> visiting;
    return typeDiscipline(package, id, visiting);
}

bool conversionAccepts(const Package& package, ConversionRule rule, TypeId from, TypeId to) {
    if ( ! package.isValid(from) || ! package.isValid(to) || package.type(from).kind != TypeKind::Integer )
        return false;

    const auto& source = package.type(from).integer;
    const auto& target = package.type(to);
    switch ( rule ) {
        case ConversionRule::IntegerWiden:
            // Any wider integer holds every unsigned value, but only a signed one holds every signed value.
            return target.kind == TypeKind::Integer && target.integer.width > source.width &&
                   (source.signedness == Signedness::Unsigned || target.integer.signedness == Signedness::Signed);
        case ConversionRule::IntegerToBool: return target.kind == TypeKind::Bool;
    }

    return false;
}

OperandRole operandRole(const Package& package, const Inst& inst, size_t index) {
    if ( inst.opcode == Opcode::Call ) {
        const auto* payload = std::get_if<FunctionPayload>(&inst.payload);
        if ( ! payload || ! package.isValid(payload->function) )
            return OperandRole::Borrow;

        const auto& callee = package.function(payload->function);
        if ( index >= callee.parameters().size() )
            return OperandRole::Borrow;

        const auto& parameter = callee.parameters()[index];
        if ( parameter.mode == ParameterMode::Take &&
             typeDiscipline(package, parameter.type) == ValueDiscipline::Affine )
            return OperandRole::Consume;
        return OperandRole::Borrow;
    }

    const auto& schema = schemaFor(inst.opcode);
    if ( schema.operandCount() == 0 )
        return OperandRole::Borrow;

    return schema.operand(index).role;
}

} // namespace spicy::detail::pir::ir
