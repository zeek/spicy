// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

#include <spicy/compiler/detail/ir/declaration.h>

namespace spicy::detail::ir {

/**
 * @defgroup ir_opcodes Spicy IR opcodes
 *
 * Spicy IR instruction semantics
 */

enum class TypeKind { Void, Integer, Bytes, ParserState, Unit, Tuple, Vector, Set, Opaque, Place, Bool, String };

enum class TypeConstraintKind {
    Any,
    Fixed,
    SameAsFunctionResult,
    /** An integer of exactly `width` bits and `signedness`. */
    ExactInteger,
    /** An unsigned integer of any width. */
    UnsignedInteger,
};

enum class Signedness { Signed, Unsigned };

struct TypeConstraint {
    TypeConstraintKind kind = TypeConstraintKind::Any;
    TypeKind fixed = TypeKind::Void;
    uint8_t width = 0;
    Signedness signedness = Signedness::Unsigned;
};

constexpr TypeConstraint anyType() { return TypeConstraint{.kind = TypeConstraintKind::Any}; }
constexpr TypeConstraint fixedType(TypeKind type) {
    return TypeConstraint{.kind = TypeConstraintKind::Fixed, .fixed = type};
}
constexpr TypeConstraint exactInteger(uint8_t width, Signedness signedness) {
    return TypeConstraint{.kind = TypeConstraintKind::ExactInteger, .width = width, .signedness = signedness};
}
constexpr TypeConstraint unsignedInteger() { return TypeConstraint{.kind = TypeConstraintKind::UnsignedInteger}; }
constexpr TypeConstraint sameAsFunctionResult() {
    return TypeConstraint{.kind = TypeConstraintKind::SameAsFunctionResult};
}

/**
 * Whether a type's values follow single-consumption ("affine") discipline or ordinary copyable
 * discipline. `parser.state` and a unit-in-progress value are affine: Spicy IR's verifier must be able
 * to prove each such value reaches at most one consuming operation, since a stale-state fork
 * (the same logical state consumed by two operations) is a IR-level semantic error regardless of
 * how any backend happens to represent the value. A tuple inherits affine discipline from any
 * affine element it carries (e.g. `tuple<parser.state, uint8>`), since projecting that element out
 * is itself a consuming operation on the affine slot.
 */
enum class ValueDiscipline { Copyable, Affine };

/** The affine discipline intrinsic to a `TypeKind` in isolation (a `Tuple` depends on its elements). */
constexpr ValueDiscipline typeKindDiscipline(TypeKind kind) {
    switch ( kind ) {
        case TypeKind::ParserState:
        case TypeKind::Unit:
        case TypeKind::Vector:
        case TypeKind::Set: return ValueDiscipline::Affine;
        case TypeKind::Void:
        case TypeKind::Integer:
        case TypeKind::Bytes:
        case TypeKind::Tuple:
        case TypeKind::Opaque:
        case TypeKind::Place:
        case TypeKind::Bool:
        case TypeKind::String: return ValueDiscipline::Copyable;
    }

    return ValueDiscipline::Copyable;
}

/**
 * How an instruction's operand relates to that operand's affine discipline, if any. Ignored for a
 * `Copyable`-discipline operand.
 */
enum class OperandRole {
    /** The operand's affine value, if any, is read without being consumed. */
    Borrow,
    /** The operand's affine value, if any, is fully consumed. It must not be used again anywhere. */
    Consume,
    /**
     * The operand's affine discipline, if any, comes from its structure (e.g. a tuple carrying an
     * affine element) rather than from the value as a whole; the consumer derives new affine
     * values from specific slots of the operand instead of consuming the operand outright.
     */
    Forward,
};

// Every opcode gets its own payload (if necessary) so that the verifier
// and printer never infers the payload meaning.

/**
 * The bits of an integer constant in two's complement, truncated to the width of the constant's type. Bits above
 * that width are zero. The type says whether the bits are signed.
 */
struct IntegerLiteral {
    uint64_t bits = 0;

    friend constexpr bool operator==(IntegerLiteral, IntegerLiteral) = default;
};

/** An explicit invalid sentinel distinguishes "no real index yet" from index 0. */
struct ArgumentPayload {
    uint32_t index = 0;

    friend constexpr bool operator==(ArgumentPayload, ArgumentPayload) = default;
};

/** An explicit invalid sentinel distinguishes "no real index yet" from index 0. */
struct TupleGetPayload {
    uint32_t index = 0;

    friend constexpr bool operator==(TupleGetPayload, TupleGetPayload) = default;
};

// Spicy IR's own byte order so that it doesn't depend on hilti
enum class ByteOrder { Little, Big, Network, Host };

struct ReadIntegerPayload {
    uint32_t width = 0;
    Signedness signedness = Signedness::Unsigned;
    ByteOrder byte_order = ByteOrder::Network;

    friend constexpr bool operator==(ReadIntegerPayload, ReadIntegerPayload) = default;
};

struct UnitPayload {
    TypeDeclId unit;

    friend constexpr bool operator==(UnitPayload, UnitPayload) = default;
};

struct FieldPayload {
    DeclId field;

    friend constexpr bool operator==(FieldPayload, FieldPayload) = default;
};

/** The regular expression that `parser.match_regexp` matches. */
struct RegExpPayload {
    RegExpId regexp;

    friend constexpr bool operator==(RegExpPayload, RegExpPayload) = default;
};

/** The byte set and minimum length of `parser.scan_bytes`. */
struct ScanBytesPayload {
    /** Byte `b` is a member if bit `b % 64` of word `b / 64` is set. */
    std::array<uint64_t, 4> set{};
    bool at_least_one = false; /**< an empty run fails */

    friend constexpr bool operator==(const ScanBytesPayload&, const ScanBytesPayload&) = default;
};

/** The literals that `parser.peek_literals` tells apart. They are distinct and not empty. */
struct LiteralSetPayload {
    std::vector<std::string> literals;

    friend bool operator==(const LiteralSetPayload&, const LiteralSetPayload&) = default;
};

struct GlobalPayload {
    GlobalId global;

    friend constexpr bool operator==(GlobalPayload, GlobalPayload) = default;
};

/** The transport protocol of a port, as the runtime's `hilti::rt::Protocol` names it. */
enum class Transport { TCP, UDP, ICMP };

struct PortLiteral {
    uint16_t number = 0;
    Transport transport = Transport::TCP;

    friend constexpr bool operator==(PortLiteral, PortLiteral) = default;
};

struct FunctionPayload {
    FunctionId function;

    friend constexpr bool operator==(FunctionPayload, FunctionPayload) = default;
};

struct ForeignFunctionPayload {
    ForeignFunctionId function;

    friend constexpr bool operator==(ForeignFunctionPayload, ForeignFunctionPayload) = default;
};

/** Successors of `core.branch`: `then_block` when its condition is true, `else_block` otherwise. */
struct BranchPayload {
    BlockId then_block;
    BlockId else_block;

    friend constexpr bool operator==(BranchPayload, BranchPayload) = default;
};

/** The successor of `core.jump`. */
struct JumpPayload {
    BlockId target;

    friend constexpr bool operator==(JumpPayload, JumpPayload) = default;
};

struct BoolLiteral {
    bool value = false;

    friend constexpr bool operator==(BoolLiteral, BoolLiteral) = default;
};

struct StringLiteral {
    std::string value;

    friend bool operator==(const StringLiteral&, const StringLiteral&) = default;
};

struct BytesLiteral {
    std::string value;

    friend bool operator==(const BytesLiteral&, const BytesLiteral&) = default;
};

/**
 * A primitive conversion. Each rule states which operand and result types it accepts.
 *
 * - `IntegerWiden`: `uintN` to `uintM` or `intM`, or `intN` to `intM`, with M > N. It cannot fail.
 * - `IntegerToBool`: any integer to `bool`, true when nonzero. It cannot fail.
 */
enum class ConversionRule { IntegerWiden, IntegerToBool };

struct ConversionPayload {
    ConversionRule rule = ConversionRule::IntegerWiden;

    friend constexpr bool operator==(ConversionPayload, ConversionPayload) = default;
};

/** The `core.phi` that a `core.upsilon` writes. */
struct UpsilonPayload {
    InstId phi;

    friend constexpr bool operator==(UpsilonPayload, UpsilonPayload) = default;
};

/** One case of `core.switch`: the value it matches, in its operand's type, and its target. */
struct SwitchCase {
    IntegerLiteral value;
    BlockId target;

    friend constexpr bool operator==(SwitchCase, SwitchCase) = default;
};

/** The successors of `core.switch`. */
struct SwitchPayload {
    std::vector<SwitchCase> cases;
    BlockId default_target;

    friend bool operator==(const SwitchPayload&, const SwitchPayload&) = default;
};

using InstPayload = std::variant<std::monostate,
                                 IntegerLiteral,
                                 ArgumentPayload,
                                 TupleGetPayload,
                                 ReadIntegerPayload,
                                 UnitPayload,
                                 FieldPayload,
                                 FunctionPayload,
                                 ForeignFunctionPayload,
                                 BoolLiteral,
                                 StringLiteral,
                                 BytesLiteral,
                                 BranchPayload,
                                 JumpPayload,
                                 GlobalPayload,
                                 PortLiteral,
                                 ConversionPayload,
                                 UpsilonPayload,
                                 SwitchPayload,
                                 RegExpPayload,
                                 ScanBytesPayload,
                                 LiteralSetPayload>;

/** The position of payload type `T` in `InstPayload`. A type that is not one of its alternatives does not compile. */
template<typename T>
consteval size_t payloadIndex() {
    constexpr auto is_t = []<typename... Ts>(const std::variant<Ts...>*) {
        return std::array<bool, sizeof...(Ts)>{std::is_same_v<T, Ts>...};
    }(static_cast<const InstPayload*>(nullptr));

    constexpr auto index = static_cast<size_t>(std::ranges::find(is_t, true) - is_t.begin());
    static_assert(index < is_t.size(), "not an alternative of InstPayload");
    return index;
}

/** How an opcode's result carries the parser state. */
enum class StateFlow { None, Fresh, Keeps, FirstOfTuple };

/** One operand of an opcode: what type it takes and how it relates to that type's discipline. */
struct OperandSpec {
    TypeConstraint type;
    OperandRole role;
};

/** The operands of an opcode. A variadic opcode's last operand repeats. */
struct Operands {
    std::array<OperandSpec, 2> specs{};
    uint8_t count = 0;
};

constexpr OperandSpec borrow(TypeConstraint type) { return {.type = type, .role = OperandRole::Borrow}; }
constexpr OperandSpec consume(TypeConstraint type) { return {.type = type, .role = OperandRole::Consume}; }
constexpr OperandSpec forward(TypeConstraint type) { return {.type = type, .role = OperandRole::Forward}; }

constexpr Operands operands(auto... specs) {
    static_assert(sizeof...(specs) <= 2);
    return Operands{.specs = {specs...}, .count = sizeof...(specs)};
}

enum class ResultKind {
    Void,
    Bool,
    Bytes,
    String,
    ParserState,
    Int64,
    UInt64,
    StateAndBytes,
    FirstOperand,
    TupleOfOperands,
    TupleElement,
    PlaceElement,
    ReadInteger,
    Call,
    ParseSubunit,
    ForeignCall,
    Unit,
    LocalPlace,
    FieldPlace,
    GlobalPlace,
    Explicit,
};

struct ResultRule {
    ResultKind kind;
    std::optional<TypeKind> explicit_kind;

    // Opcode rows can name either a derived result or an explicit type.
    // NOLINTNEXTLINE(misc-explicit-constructor)
    constexpr ResultRule(ResultKind kind) : kind(kind) {}
    // NOLINTNEXTLINE(misc-explicit-constructor)
    constexpr ResultRule(TypeKind kind) : kind(ResultKind::Explicit), explicit_kind(kind) {}
};

/**
 * @defgroup ir_opcode_table The opcode table
 *
 * Each row starts with the Opcode enum name. The remaining arguments initialize OpcodeSchema.
 * Keep fields in declaration order. Payload, flags and state flow can use the defaults.
 */
// clang-format off
#define SPICY_IR_OPCODES(X) \
    /**
     * Adds two values of the same integer type, with the result in that type. Overflow fails at runtime.
     *
     * Both operands have the same integer type, which the verifier checks; the result has that type too.
     */ \
    X(Add, .spelling = "core.add", \
      .operands = operands(borrow(anyType()), borrow(anyType())), \
      .result = ResultKind::FirstOperand) \
    /**
     * Returns from a function. The operand must have the same type as function return.
     */ \
    X(Return, .spelling = "core.return", \
      .operands = operands(borrow(sameAsFunctionResult())), \
      .result = ResultKind::Void, \
      .is_terminator = true) \
    /**
     * Gets the argument at the provided position. Same type as the resulting value.
     */ \
    X(Argument, .spelling = "core.argument", \
      .operands = operands(), \
      .result = ResultKind::Explicit, \
      .payload_index = payloadIndex<ArgumentPayload>()) \
    /**
     * Gets the tuple value at the provided position. Same type as that tuple position's value.
     */ \
    X(TupleGet, .spelling = "core.tuple_get", \
      .operands = operands(forward(anyType())), \
      .result = ResultKind::TupleElement, \
      .payload_index = payloadIndex<TupleGetPayload>()) \
    /**
     * Parses an integer from the provided parser state. Returns a tuple with the updated
     * parser state and the parsed value.
     *
     * Fails at the end of input or its bound with `expecting N bytes for unpacking value (A byte(s) available)`.
     */ \
    X(ReadInteger, .spelling = "parser.read_integer", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::ReadInteger, \
      .payload_index = payloadIndex<ReadIntegerPayload>(), \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Finishes parsing for the unit and returns the parsed value. This is an alternative
     * to a simple function return, but for parse functions.
     *
     * Operand 1 is the unit value, which must match the owning parser function's result type, like `core.return`'s operand.
     */ \
    X(Finish, .spelling = "parser.finish", \
      .operands = operands(consume(fixedType(TypeKind::ParserState)), consume(sameAsFunctionResult())), \
      .result = ResultKind::Void, \
      .is_terminator = true, \
      .parser_only = true) \
    /**
     * Initializes a unit for parsing.
     */ \
    X(UnitCreate, .spelling = "unit.create", \
      .operands = operands(), \
      .result = ResultKind::Unit, \
      .payload_index = payloadIndex<UnitPayload>()) \
    /**
     * Marks the field as done parsing and returns the updated unit value. This is the
     * point where the field will get stored and is its fully parsed value.
     *
     * Operand 1 is the field value, whose type depends on the payload's field, so the verifier checks it.
     */ \
    X(PublishField, .spelling = "unit.publish_field", \
      .operands = operands(consume(anyType()), consume(anyType())), \
      .result = ResultKind::FirstOperand, \
      .payload_index = payloadIndex<FieldPayload>()) \
    /**
     * Retrieves an argument to a nested region. Same as Argument, but for the region.
     */ \
    X(RegionArgument, .spelling = "core.region_argument", \
      .operands = operands(), \
      .result = ResultKind::Explicit, \
      .payload_index = payloadIndex<ArgumentPayload>()) \
    /**
     * Supplies the value(s) of a nested region. Must return what the owning operation
     * expects.
     */ \
    X(Yield, .spelling = "core.yield", \
      .operands = operands(consume(anyType())), \
      .result = ResultKind::Void, \
      .is_terminator = true, \
      .variadic = true) \
    /**
     * Creates an empty vector of the specified type.
     */ \
    X(VectorEmpty, .spelling = "core.vector_empty", \
      .operands = operands(), \
      .result = TypeKind::Vector) \
    /**
     * Appends an element to the supplied vector. It consumes the collection and returns
     * the updated collection.
     */ \
    X(VectorAppend, .spelling = "core.vector_append", \
      .operands = operands(consume(fixedType(TypeKind::Vector)), consume(anyType())), \
      .result = ResultKind::FirstOperand) \
    /**
     * Enters a bounded region, where the parser state is bounded to a certain byte
     * length. The returned bounded parser state is used for various other bounded
     * operations.
     *
     * Fails with `&size value N exceeds the remaining stream offset range` if the bound is past the largest offset.
     */ \
    X(EnterBound, .spelling = "parser.enter_bound", \
      .operands = operands(consume(fixedType(TypeKind::ParserState)), borrow(unsignedInteger())), \
      .result = ResultKind::ParserState, \
      .state_flow = StateFlow::Fresh) \
    /**
     * Leaves a bounded region, which was entered via EnterBound. Must consume the full
     * bounded parser state.
     *
     * Fails with `&size amount not consumed: expected N bytes, but got M bytes` otherwise.
     */ \
    X(LeaveBound, .spelling = "parser.leave_bound", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::ParserState, \
      .state_flow = StateFlow::Fresh) \
    /**
     * Repeats until a bound is reached. Returns a tuple containing the parser state and
     * the carried value.
     *
     * Fails with `loop body did not change input position, possible infinite loop` if an iteration consumes nothing.
     */ \
    X(RepeatToBound, .spelling = "parser.repeat_to_bound", \
      .operands = operands(consume(anyType())), \
      .result = ResultKind::TupleOfOperands, \
      .variadic = true, \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Parses a unit from within some other unit. Returns a tuple with the updated parser
     * state and the parsed value.
     */ \
    X(ParseSubunit, .spelling = "parser.parse_subunit", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::ParseSubunit, \
      .payload_index = payloadIndex<FunctionPayload>(), \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Parses as many bytes as its `uint64` length operand says. Returns a tuple with the updated parser state and the
     * parsed value.
     *
     * Fails at the end of input or its bound with `expected N bytes (A available)`.
     *
     * The length is a `uint64`, which the verifier checks.
     */ \
    X(ReadBytes, .spelling = "parser.read_bytes", \
      .operands = operands(consume(fixedType(TypeKind::ParserState)), borrow(exactInteger(64, Signedness::Unsigned))), \
      .result = ResultKind::StateAndBytes, \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Invokes a foreign function (via its payload). Operands are call arguments. Result
     * type matches the declared result.
     *
     * Spicy IR does not inspect opaque calls and their implementation. These may potentially
     * read or write external state.
     *
     * The operands are checked against the payload's declaration, so any count is allowed here. The result is that declaration's result type. A foreign function may read and write any state, so it is opaque to every analysis.
     */ \
    X(OpaqueOp, .spelling = "opaque.op", \
      .operands = operands(), \
      .result = ResultKind::ForeignCall, \
      .payload_index = payloadIndex<ForeignFunctionPayload>(), \
      .variadic = true) \
    /**
     * A simple call for a user-defined function. Operands are call operands.
     *
     * Operands follow the callee's parameters, which the verifier checks against the payload.
     */ \
    X(Call, .spelling = "core.call", \
      .operands = operands(), \
      .result = ResultKind::Call, \
      .payload_index = payloadIndex<FunctionPayload>(), \
      .variadic = true) \
    /**
     * A local storage location. This distinguishes SSA values from the legitimate user-defined variables.
     */ \
    X(LocalPlace, .spelling = "core.local_place", \
      .operands = operands(consume(anyType())), \
      .result = ResultKind::LocalPlace) \
    /**
     * Retrieves the value from a place.
     *
     * A load of a conditional field fails if the field is unset. Whether a field is conditional is a property of the package, so every load may fail here, and the backend drops the check for a field that is always present.
     */ \
    X(Load, .spelling = "core.load", \
      .operands = operands(borrow(anyType())), \
      .result = ResultKind::PlaceElement) \
    /**
     * Stores the value into a place.
     */ \
    X(Store, .spelling = "core.store", \
      .operands = operands(borrow(anyType()), consume(anyType())), \
      .result = ResultKind::Void) \
    /**
     * Creates a tuple with the provided operands.
     *
     * Operands are the elements, in order; the result is the tuple of their types.
     */ \
    X(Tuple, .spelling = "core.tuple", \
      .operands = operands(), \
      .result = ResultKind::TupleOfOperands, \
      .variadic = true) \
    /**
     * Creates a boolean.
     */ \
    X(BoolConstant, .spelling = "core.bool_constant", \
      .operands = operands(), \
      .result = ResultKind::Bool, \
      .payload_index = payloadIndex<BoolLiteral>()) \
    /**
     * Creates a string.
     */ \
    X(StringConstant, .spelling = "core.string_constant", \
      .operands = operands(), \
      .result = ResultKind::String, \
      .payload_index = payloadIndex<StringLiteral>()) \
    /**
     * Creates a bytes constant.
     */ \
    X(BytesConstant, .spelling = "core.bytes_constant", \
      .operands = operands(), \
      .result = ResultKind::Bytes, \
      .payload_index = payloadIndex<BytesLiteral>()) \
    /**
     * Storage of a field.
     *
     * Operand 0 is the unit being parsed, borrowed to address one of its fields as a place.
     */ \
    X(FieldPlace, .spelling = "unit.field_place", \
      .operands = operands(borrow(anyType())), \
      .result = ResultKind::FieldPlace, \
      .payload_index = payloadIndex<FieldPayload>()) \
    /**
     * If-then-else. First operand is the condition. The payload contains two blocks for
     * the then/else results.
     *
     * Operand 0 is the condition; both successors are in the payload.
     */ \
    X(Branch, .spelling = "core.branch", \
      .operands = operands(borrow(fixedType(TypeKind::Bool))), \
      .result = ResultKind::Void, \
      .payload_index = payloadIndex<BranchPayload>(), \
      .is_terminator = true) \
    /**
     * An unconditional jump. Used, for example, in an if statement to jump to
     * the next block.
     */ \
    X(Jump, .spelling = "core.jump", \
      .operands = operands(), \
      .result = ResultKind::Void, \
      .payload_index = payloadIndex<JumpPayload>(), \
      .is_terminator = true) \
    /**
     * Checks for equality.
     *
     * Both operands have the same type, which the verifier checks against the comparable types.
     */ \
    X(Equal, .spelling = "core.equal", \
      .operands = operands(borrow(anyType()), borrow(anyType())), \
      .result = ResultKind::Bool) \
    /**
     * A reference to a global variable.
     */ \
    X(GlobalPlace, .spelling = "core.global_place", \
      .operands = operands(), \
      .result = ResultKind::GlobalPlace, \
      .payload_index = payloadIndex<GlobalPayload>()) \
    /**
     * An integer constant. The result type gives its width and signedness.
     */ \
    X(IntConstant, .spelling = "core.int_constant", \
      .operands = operands(), \
      .result = TypeKind::Integer, \
      .payload_index = payloadIndex<IntegerLiteral>()) \
    /**
     * A constant for foreign values, such as hilti::Protocol.
     */ \
    X(ForeignConstant, .spelling = "core.foreign_constant", \
      .operands = operands(), \
      .result = TypeKind::Opaque, \
      .payload_index = payloadIndex<StringLiteral>()) \
    /**
     * A port constant.
     */ \
    X(PortConstant, .spelling = "core.port_constant", \
      .operands = operands(), \
      .result = TypeKind::Opaque, \
      .payload_index = payloadIndex<PortLiteral>()) \
    /**
     * Produces an empty set.
     */ \
    X(SetEmpty, .spelling = "core.set_empty", \
      .operands = operands(), \
      .result = TypeKind::Set) \
    /**
     * Inserts an element into a set. Consumes the collection and returns the updated
     * set.
     */ \
    X(SetInsert, .spelling = "core.set_insert", \
      .operands = operands(consume(fixedType(TypeKind::Set)), consume(anyType())), \
      .result = ResultKind::FirstOperand) \
    /**
     * Tells the runtime that it is done with input before the current cursor. Returns
     * new parser state.
     */ \
    X(ReleaseInput, .spelling = "parser.release_input", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::ParserState, \
      .state_flow = StateFlow::Keeps) \
    /**
     * Converts its operand to the result type by the rule its payload names. Each rule is one primitive step; the
     * frontend has already chosen it, so Spicy IR never selects or ranks conversions.
     *
     * The rule decides which operand and result types are valid, which the verifier checks.
     */ \
    X(Convert, .spelling = "core.convert", \
      .operands = operands(borrow(anyType())), \
      .result = ResultKind::Explicit, \
      .payload_index = payloadIndex<ConversionPayload>()) \
    /**
     * Reads the value that the last `core.upsilon` targeting this Phi wrote into its shadow. Every path to a Phi must
     * write the shadow after the Phi's previous execution, and no path may write it twice without the Phi in between.
     * A Phi may appear anywhere in its function's body.
     */ \
    X(Phi, .spelling = "core.phi", \
      .operands = operands(), \
      .result = ResultKind::Explicit) \
    /**
     * Writes its operand into the shadow of the `core.phi` that its payload names. The target is not an operand and not
     * a use of the Phi's result. An affine operand is consumed.
     *
     * The operand has the target Phi's type, which the verifier checks.
     */ \
    X(Upsilon, .spelling = "core.upsilon", \
      .operands = operands(consume(anyType())), \
      .result = ResultKind::Void, \
      .payload_index = payloadIndex<UpsilonPayload>()) \
    /**
     * Transfers control to the target of the case whose value equals the integer operand, or to the default target if
     * no case does. Several cases may share a target.
     */ \
    X(Switch, .spelling = "core.switch", \
      .operands = operands(borrow(fixedType(TypeKind::Integer))), \
      .result = ResultKind::Void, \
      .payload_index = payloadIndex<SwitchPayload>(), \
      .is_terminator = true) \
    /**
     * Parses the bytes literal of its payload. Returns a tuple with the updated parser state and the literal.
     *
     * Fails at the end of input or its bound with `expected N bytes for bytes literal "L" (A available)`, and with
     * `expected bytes literal "L" but input starts with "I"` on other input.
     */ \
    X(ExpectBytes, .spelling = "parser.expect_bytes", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::StateAndBytes, \
      .payload_index = payloadIndex<BytesLiteral>(), \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Ends the parser function with a parse error whose description is its string operand.
     */ \
    X(Fail, .spelling = "parser.fail", \
      .operands = operands(consume(fixedType(TypeKind::ParserState)), borrow(fixedType(TypeKind::String))), \
      .result = ResultKind::Void, \
      .is_terminator = true, \
      .parser_only = true) \
    /**
     * Matches the regular expression of its payload at the start of the input. Returns a tuple with the updated
     * parser state and the matched bytes, which end at the cursor.
     *
     * The match is anchored and the longest one. It is decided as soon as no transition is possible from the current
     * state, or at the end of input or its bound, whichever comes first. An empty match succeeds. Suspending for more
     * input continues the match instead of retrying it. Fails with `failed to match regular expression`.
     *
     * The runtime's matcher is allocated for each match.
     */ \
    X(MatchRegExp, .spelling = "parser.match_regexp", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::StateAndBytes, \
      .payload_index = payloadIndex<RegExpPayload>(), \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Consumes the longest run of bytes that are in the set of its payload, and returns a tuple with the updated parser
     * state and the run. The run ends at the first byte outside the set, at the end of input, or at the bound. An empty
     * run fails with `failed to match regular expression` if the payload says that a run needs a byte.
     *
     * It is `parser.match_regexp` of a single byte class repeated, without the matcher.
     *
     * A scan reads input as a match does, but has no matcher to allocate.
     */ \
    X(ScanBytes, .spelling = "parser.scan_bytes", \
      .operands = operands(consume(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::StateAndBytes, \
      .payload_index = payloadIndex<ScanBytesPayload>(), \
      .state_flow = StateFlow::FirstOfTuple) \
    /**
     * Looks at the input without consuming it, and returns an `int64` that tells which literal of its payload the input
     * starts with: `k` in 1..n is the index of the longest literal that matches, `0` is no match, and `-1` is the end
     * of input with no byte available. It waits until the longest literal's length is available or the input ends, and
     * an active byte bound ends the input. Its only failure is a gap. Borrows the parser state.
     *
     * A peek reads input and waits for it like a read, but consumes nothing.
     */ \
    X(PeekLiterals, .spelling = "parser.peek_literals", \
      .operands = operands(borrow(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::Int64, \
      .payload_index = payloadIndex<LiteralSetPayload>()) \
    /**
     * The offset of the cursor of its parser state, as a `uint64`. Borrows the parser state.
     */ \
    X(Offset, .spelling = "parser.offset", \
      .operands = operands(borrow(fixedType(TypeKind::ParserState))), \
      .result = ResultKind::UInt64) \
    /**
     * Passes its parser state through, unless the state's offset equals its second operand, a `uint64` offset that was
     * read earlier. Then it fails with `loop body did not change input position, possible infinite loop`.
     *
     * The offset is a `uint64`, which the verifier checks.
     */ \
    X(RequireProgress, .spelling = "parser.require_progress", \
      .operands = operands(consume(fixedType(TypeKind::ParserState)), borrow(exactInteger(64, Signedness::Unsigned))), \
      .result = ResultKind::ParserState, \
      .state_flow = StateFlow::Keeps)
// clang-format on

/**
 * A Spicy IR instruction's operation
 *
 * @ingroup ir_opcodes
 */
enum class Opcode {
#define SPICY_IR_OPCODE_NAME(name, ...) name,
    SPICY_IR_OPCODES(SPICY_IR_OPCODE_NAME)
#undef SPICY_IR_OPCODE_NAME
};

struct OpcodeSchema {
    std::string_view spelling;
    Operands operands;
    ResultRule result;
    size_t payload_index = payloadIndex<std::monostate>(); /**< the position in `InstPayload` of its payload type */
    bool is_terminator = false;
    bool variadic = false;
    bool parser_only = false;
    StateFlow state_flow = StateFlow::None;

    constexpr size_t operandCount() const { return operands.count; }

    /** The operand at `index`; a variadic opcode's last operand covers the rest. */
    constexpr const OperandSpec& operand(size_t index) const {
        return operands.specs[std::min<size_t>(index, operands.count - 1)];
    }
};

namespace detail {

inline constexpr std::array KSchemas{
#define SPICY_IR_OPCODE_SCHEMA(name, ...) OpcodeSchema{__VA_ARGS__},
    SPICY_IR_OPCODES(SPICY_IR_OPCODE_SCHEMA)
#undef SPICY_IR_OPCODE_SCHEMA
};

} // namespace detail

/** The schema of `opcode`, which the opcode table orders like the enum. */
constexpr const OpcodeSchema& schemaFor(Opcode opcode) { return detail::KSchemas[static_cast<size_t>(opcode)]; }

} // namespace spicy::detail::ir
