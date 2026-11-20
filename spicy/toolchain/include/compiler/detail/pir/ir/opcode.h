// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

#include <spicy/compiler/detail/pir/ir/declaration.h>

namespace spicy::detail::pir::ir {

/**
 * @defgroup pir_opcodes PIR opcodes
 *
 * PIR instruction semantics
 */

enum class TypeKind { Void, Integer, Bytes, ParserState, Unit, Tuple, Vector, Set, Opaque, Place, Bool, String };

enum class TypeConstraintKind {
    Any,
    Fixed,
    SameAsOperand,
    SameAsFunctionResult,
    /** An integer of exactly `width` bits and `signedness`. */
    ExactInteger,
    /** An unsigned integer of any width. */
    UnsignedInteger,
    /** `tuple<parser.state, bytes>`, which is what a read of bytes returns. */
    StateAndBytes,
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
constexpr TypeConstraint stateAndBytes() { return TypeConstraint{.kind = TypeConstraintKind::StateAndBytes}; }
constexpr TypeConstraint sameAsOperand() { return TypeConstraint{.kind = TypeConstraintKind::SameAsOperand}; }
constexpr TypeConstraint sameAsFunctionResult() {
    return TypeConstraint{.kind = TypeConstraintKind::SameAsFunctionResult};
}

/**
 * Whether a type's values follow single-consumption ("affine") discipline or ordinary copyable
 * discipline. `parser.state` and a unit-in-progress value are affine: PIR's verifier must be able
 * to prove each such value reaches at most one consuming operation, since a stale-state fork
 * (the same logical state consumed by two operations) is a PIR-level semantic error regardless of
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
    static constexpr uint32_t Invalid = UINT32_MAX;

    uint32_t index = Invalid;

    friend constexpr bool operator==(ArgumentPayload, ArgumentPayload) = default;
};

/** An explicit invalid sentinel distinguishes "no real index yet" from index 0. */
struct TupleGetPayload {
    static constexpr uint32_t Invalid = UINT32_MAX;

    uint32_t index = Invalid;

    friend constexpr bool operator==(TupleGetPayload, TupleGetPayload) = default;
};

// PIR's own byte order so that it doesn't depend on hilti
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

enum class PayloadKind {
    None,
    IntegerLiteral,
    Argument,
    TupleGet,
    ReadInteger,
    Unit,
    Field,
    Function,
    ForeignFunction,
    BoolLiteral,
    StringLiteral,
    BytesLiteral,
    Branch,
    Jump,
    Global,
    Port,
    Conversion,
    Upsilon,
    Switch,
    RegExp,
    ScanBytes,
    LiteralSet,
};

/** Whether a suspending parser read consumes bytes and how it resumes. */
enum class SuspendBehavior {
    /** The operation starts over on resumption, so it only needs the input that it has not yet consumed. */
    SuspendAndRetry,
    /** The operation resumes with its internal progress intact. Only the backend holds that progress. */
    SuspendAndContinue,
};

/** How a parser operation completes when its outcome is a failure rather than a value. */
enum class FailureOutcome {
    UnexpectedEod,
    Gap,
    BoundExceeded,
    InvalidBound,
    Mismatch,
    Result, /**< not a failure: the operation completes with a result that says so */
};
enum class FailureCursor { OperationStart, Current };

/**
 * Each opcode has a contract for how it behaves on success, insufficient
 * input, etc. A failure carries a description, which each opcode's documentation gives as legacy parsing words it, and
 * the location of the failing operation. A read that crosses a bound fails as if the input ended there, with the bytes
 * up to the bound available. This is high-level in the parser rather than modelled as procedural
 * code. The same contract applies to ALL opcodes of the same type. Any new
 * contract expectations may be added as the need arises.
 */
struct ParserOperationContract {
    /** Bytes consumed and the cursor advanced by on success; -1 means "not exactly-N-bytes." */
    int64_t success_consumption_bytes = 0;
    SuspendBehavior insufficient_input = SuspendBehavior::SuspendAndRetry;
    FailureOutcome eod = FailureOutcome::UnexpectedEod;
    FailureOutcome gap = FailureOutcome::Gap;
    FailureOutcome bound = FailureOutcome::BoundExceeded;
    /** The outcome when the input does not match what the operation expects, if it expects anything. */
    std::optional<FailureOutcome> mismatch;
    FailureCursor failure_cursor = FailureCursor::OperationStart;

    friend constexpr bool operator==(const ParserOperationContract&, const ParserOperationContract&) = default;
};

/** The effects used by passes that must preserve parser outcomes and publication order. */
struct OperationEffects {
    bool reads_input = false;
    /** Lets the host drop retained input before the cursor. Later parser operations cannot read it again. */
    bool releases_input = false;
    bool changes_parser_state = false;
    bool allocates = false;
    bool publishes = false;
    bool may_suspend = false;
    bool may_fail = false;
    bool reads_world = false;
    bool writes_world = false;
    bool reads_places = false;
    bool writes_places = false;
    /** Reads or writes the shadow of a Phi. */
    bool reads_shadow = false;
    bool writes_shadow = false;
};

/** Whether `payload` holds the alternative expected for `kind`. */
constexpr bool payloadMatchesKind(const InstPayload& payload, PayloadKind kind) {
    switch ( kind ) {
        case PayloadKind::None: return std::holds_alternative<std::monostate>(payload);
        case PayloadKind::IntegerLiteral: return std::holds_alternative<IntegerLiteral>(payload);
        case PayloadKind::Argument: return std::holds_alternative<ArgumentPayload>(payload);
        case PayloadKind::TupleGet: return std::holds_alternative<TupleGetPayload>(payload);
        case PayloadKind::ReadInteger: return std::holds_alternative<ReadIntegerPayload>(payload);
        case PayloadKind::Unit: return std::holds_alternative<UnitPayload>(payload);
        case PayloadKind::Field: return std::holds_alternative<FieldPayload>(payload);
        case PayloadKind::Function: return std::holds_alternative<FunctionPayload>(payload);
        case PayloadKind::ForeignFunction: return std::holds_alternative<ForeignFunctionPayload>(payload);
        case PayloadKind::BoolLiteral: return std::holds_alternative<BoolLiteral>(payload);
        case PayloadKind::StringLiteral: return std::holds_alternative<StringLiteral>(payload);
        case PayloadKind::BytesLiteral: return std::holds_alternative<BytesLiteral>(payload);
        case PayloadKind::Branch: return std::holds_alternative<BranchPayload>(payload);
        case PayloadKind::Jump: return std::holds_alternative<JumpPayload>(payload);
        case PayloadKind::Global: return std::holds_alternative<GlobalPayload>(payload);
        case PayloadKind::Port: return std::holds_alternative<PortLiteral>(payload);
        case PayloadKind::Conversion: return std::holds_alternative<ConversionPayload>(payload);
        case PayloadKind::Upsilon: return std::holds_alternative<UpsilonPayload>(payload);
        case PayloadKind::Switch: return std::holds_alternative<SwitchPayload>(payload);
        case PayloadKind::RegExp: return std::holds_alternative<RegExpPayload>(payload);
        case PayloadKind::ScanBytes: return std::holds_alternative<ScanBytesPayload>(payload);
        case PayloadKind::LiteralSet: return std::holds_alternative<LiteralSetPayload>(payload);
    }

    return false;
}

/** How an opcode's result carries the parser state. */
enum class StateFlow { None, Fresh, Keeps, FirstOfTuple };

namespace detail {

enum class Flag {
    Terminator,
    Pure,
    Variadic,
    /** Only a parser function may contain it. */
    ParserOnly,
    /** Its result is a new parser state. */
    FreshState,
    /** Its result is its operand's parser state, with the same position and bound. */
    KeepsState,
    /** Its result is a tuple whose first element is the updated parser state. */
    StateInTuple,
};

enum class Effect {
    ReadsInput,
    ReleasesInput,
    ChangesParserState,
    Allocates,
    Publishes,
    MaySuspend,
    MayFail,
    ReadsWorld,
    WritesWorld,
    ReadsPlaces,
    WritesPlaces,
    ReadsShadow,
    WritesShadow,
};

// The names that the opcode rows use.
using enum Flag;
using enum Effect;

struct Flags {
    bool terminator = false;
    bool pure = false;
    bool variadic = false;
    bool parser_only = false;
    StateFlow state_flow = StateFlow::None;
};

constexpr Flags flags(auto... set) {
    Flags f;
    auto apply = [&](Flag x) {
        switch ( x ) {
            case Flag::Terminator: f.terminator = true; break;
            case Flag::Pure: f.pure = true; break;
            case Flag::Variadic: f.variadic = true; break;
            case Flag::ParserOnly: f.parser_only = true; break;
            case Flag::FreshState: f.state_flow = StateFlow::Fresh; break;
            case Flag::KeepsState: f.state_flow = StateFlow::Keeps; break;
            case Flag::StateInTuple: f.state_flow = StateFlow::FirstOfTuple; break;
        }
    };
    (apply(set), ...);
    return f;
}

constexpr OperationEffects fx(auto... set) {
    OperationEffects e;
    auto apply = [&](Effect x) {
        switch ( x ) {
            case Effect::ReadsInput: e.reads_input = true; break;
            case Effect::ReleasesInput: e.releases_input = true; break;
            case Effect::ChangesParserState: e.changes_parser_state = true; break;
            case Effect::Allocates: e.allocates = true; break;
            case Effect::Publishes: e.publishes = true; break;
            case Effect::MaySuspend: e.may_suspend = true; break;
            case Effect::MayFail: e.may_fail = true; break;
            case Effect::ReadsWorld: e.reads_world = true; break;
            case Effect::WritesWorld: e.writes_world = true; break;
            case Effect::ReadsPlaces: e.reads_places = true; break;
            case Effect::WritesPlaces: e.writes_places = true; break;
            case Effect::ReadsShadow: e.reads_shadow = true; break;
            case Effect::WritesShadow: e.writes_shadow = true; break;
        }
    };
    (apply(set), ...);
    return e;
}

} // namespace detail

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

namespace detail {

inline constexpr ParserOperationContract KReadIntegerContract{
    .success_consumption_bytes = -1,
    .insufficient_input = SuspendBehavior::SuspendAndRetry,
    .eod = FailureOutcome::UnexpectedEod,
    .gap = FailureOutcome::Gap,
};

inline constexpr ParserOperationContract KReadBytesContract{
    .success_consumption_bytes = -1,
    .insufficient_input = SuspendBehavior::SuspendAndRetry,
    .eod = FailureOutcome::UnexpectedEod,
    .gap = FailureOutcome::Gap,
    .bound = FailureOutcome::BoundExceeded,
    .failure_cursor = FailureCursor::OperationStart,
};

inline constexpr ParserOperationContract KExpectBytesContract{
    .success_consumption_bytes = -1,
    .insufficient_input = SuspendBehavior::SuspendAndRetry,
    .eod = FailureOutcome::UnexpectedEod,
    .gap = FailureOutcome::Gap,
    .bound = FailureOutcome::BoundExceeded,
    .mismatch = FailureOutcome::Mismatch,
    .failure_cursor = FailureCursor::OperationStart,
};

// The end of input and the bound finish the match instead of failing it, so a failure there is a mismatch.
inline constexpr ParserOperationContract KMatchRegExpContract{
    .success_consumption_bytes = -1,
    .insufficient_input = SuspendBehavior::SuspendAndContinue,
    .eod = FailureOutcome::Mismatch,
    .gap = FailureOutcome::Gap,
    .bound = FailureOutcome::Mismatch,
    .mismatch = FailureOutcome::Mismatch,
    .failure_cursor = FailureCursor::OperationStart,
};

// The end of input and the bound end the wait and make the result, so only a gap fails.
inline constexpr ParserOperationContract KPeekLiteralsContract{
    .success_consumption_bytes = 0,
    .insufficient_input = SuspendBehavior::SuspendAndRetry,
    .eod = FailureOutcome::Result,
    .gap = FailureOutcome::Gap,
    .bound = FailureOutcome::Result,
};

inline constexpr ParserOperationContract KSubunitContract{
    .success_consumption_bytes = -1,
    .insufficient_input = SuspendBehavior::SuspendAndRetry,
    .eod = FailureOutcome::UnexpectedEod,
    .gap = FailureOutcome::Gap,
    .bound = FailureOutcome::BoundExceeded,
    .failure_cursor = FailureCursor::Current,
};

} // namespace detail

/**
 * @defgroup pir_opcode_table The opcode table
 *
 * One row per opcode: its name, spelling, operands, result type, payload kind, flags, parser contract and effects.
 * Adding a row adds the opcode. Each row is followed by what its opcode means.
 */
// clang-format off
#define PIR_OPCODES(X)                                                                                         \
    /**
     * Adds two values of the same integer type, with the result in that type. Overflow fails at runtime.
     *
     * Both operands have the same integer type, which the verifier checks; the result has that type too.
     */ \
    X(Add, "core.add", operands(borrow(anyType()), borrow(anyType())), sameAsOperand(), \
      None, flags(), std::nullopt, fx(MayFail)) \
    /**
     * Returns from a function. The operand must have the same type as function return.
     */ \
    X(Return, "core.return", operands(borrow(sameAsFunctionResult())), fixedType(TypeKind::Void), \
      None, flags(Terminator), std::nullopt, fx()) \
    /**
     * Gets the argument at the provided position. Same type as the resulting value.
     */ \
    X(Argument, "core.argument", operands(), anyType(), \
      Argument, flags(Pure), std::nullopt, fx()) \
    /**
     * Gets the tuple value at the provided position. Same type as that tuple position's value.
     */ \
    X(TupleGet, "core.tuple_get", operands(forward(anyType())), anyType(), \
      TupleGet, flags(Pure), std::nullopt, fx()) \
    /**
     * Parses an integer from the provided parser state. Returns a tuple with the updated
     * parser state and the parsed value.
     *
     * Fails at the end of input or its bound with `expecting N bytes for unpacking value (A byte(s) available)`.
     */ \
    X(ReadInteger, "parser.read_integer", operands(consume(fixedType(TypeKind::ParserState))), anyType(), \
      ReadInteger, flags(StateInTuple), KReadIntegerContract, fx(ReadsInput, ChangesParserState, MaySuspend, MayFail)) \
    /**
     * Finishes parsing for the unit and returns the parsed value. This is an alternative
     * to a simple function return, but for parse functions.
     *
     * Operand 1 is the unit value, which must match the owning parser function's result type, like `core.return`'s operand.
     */ \
    X(Finish, "parser.finish", operands(consume(fixedType(TypeKind::ParserState)), consume(sameAsFunctionResult())), fixedType(TypeKind::Void), \
      None, flags(Terminator, ParserOnly), std::nullopt, fx()) \
    /**
     * Initializes a unit for parsing.
     */ \
    X(UnitCreate, "unit.create", operands(), anyType(), \
      Unit, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Marks the field as done parsing and returns the updated unit value. This is the
     * point where the field will get stored and is its fully parsed value.
     *
     * Operand 1 is the field value, whose type depends on the payload's field, so the verifier checks it.
     */ \
    X(PublishField, "unit.publish_field", operands(consume(anyType()), consume(anyType())), sameAsOperand(), \
      Field, flags(), std::nullopt, fx(Publishes)) \
    /**
     * Retrieves an argument to a nested region. Same as Argument, but for the region.
     */ \
    X(RegionArgument, "core.region_argument", operands(), anyType(), \
      Argument, flags(Pure), std::nullopt, fx()) \
    /**
     * Supplies the value(s) of a nested region. Must return what the owning operation
     * expects.
     */ \
    X(Yield, "core.yield", operands(consume(anyType())), fixedType(TypeKind::Void), \
      None, flags(Terminator, Variadic), std::nullopt, fx()) \
    /**
     * Creates an empty vector of the specified type.
     */ \
    X(VectorEmpty, "core.vector_empty", operands(), fixedType(TypeKind::Vector), \
      None, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Appends an element to the supplied vector. It consumes the collection and returns
     * the updated collection.
     */ \
    X(VectorAppend, "core.vector_append", operands(consume(fixedType(TypeKind::Vector)), consume(anyType())), sameAsOperand(), \
      None, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Enters a bounded region, where the parser state is bounded to a certain byte
     * length. The returned bounded parser state is used for various other bounded
     * operations.
     *
     * Fails with `&size value N exceeds the remaining stream offset range` if the bound is past the largest offset.
     */ \
    X(EnterBound, "parser.enter_bound", operands(consume(fixedType(TypeKind::ParserState)), borrow(unsignedInteger())), fixedType(TypeKind::ParserState), \
      None, flags(FreshState), std::nullopt, fx(ChangesParserState, MayFail)) \
    /**
     * Leaves a bounded region, which was entered via EnterBound. Must consume the full
     * bounded parser state.
     *
     * Fails with `&size amount not consumed: expected N bytes, but got M bytes` otherwise.
     */ \
    X(LeaveBound, "parser.leave_bound", operands(consume(fixedType(TypeKind::ParserState))), fixedType(TypeKind::ParserState), \
      None, flags(FreshState), std::nullopt, fx(ChangesParserState, MayFail)) \
    /**
     * Repeats until a bound is reached. Returns a tuple containing the parser state and
     * the carried value.
     *
     * Fails with `loop body did not change input position, possible infinite loop` if an iteration consumes nothing.
     */ \
    X(RepeatToBound, "parser.repeat_to_bound", operands(consume(anyType())), fixedType(TypeKind::Tuple), \
      None, flags(Variadic, StateInTuple), KSubunitContract, fx(ReadsInput, ChangesParserState, Allocates, MaySuspend, MayFail)) \
    /**
     * Parses a unit from within some other unit. Returns a tuple with the updated parser
     * state and the parsed value.
     */ \
    X(ParseSubunit, "parser.parse_subunit", operands(consume(fixedType(TypeKind::ParserState))), fixedType(TypeKind::Tuple), \
      Function, flags(StateInTuple), KSubunitContract, fx(ReadsInput, ChangesParserState, MaySuspend, MayFail)) \
    /**
     * Parses as many bytes as its `uint64` length operand says. Returns a tuple with the updated parser state and the
     * parsed value.
     *
     * Fails at the end of input or its bound with `expected N bytes (A available)`.
     *
     * The length is a `uint64`, which the verifier checks.
     */ \
    X(ReadBytes, "parser.read_bytes", operands(consume(fixedType(TypeKind::ParserState)), borrow(exactInteger(64, Signedness::Unsigned))), stateAndBytes(), \
      None, flags(StateInTuple), KReadBytesContract, fx(ReadsInput, ChangesParserState, MaySuspend, MayFail)) \
    /**
     * Invokes a foreign function (via its payload). Operands are call arguments. Result
     * type matches the declared result.
     *
     * PIR does not inspect opaque calls and their implementation. These may potentially
     * read or write external state.
     *
     * The operands are checked against the payload's declaration, so any count is allowed here. The result is that declaration's result type. A foreign function may read and write any state, so it is opaque to every analysis.
     */ \
    X(OpaqueOp, "opaque.op", operands(), anyType(), \
      ForeignFunction, flags(Variadic), std::nullopt, fx(MayFail, ReadsWorld, WritesWorld, ReadsPlaces, WritesPlaces)) \
    /**
     * A simple call for a user-defined function. Operands are call operands.
     *
     * Operands follow the callee's parameters, which the verifier checks against the payload.
     */ \
    X(Call, "core.call", operands(), anyType(), \
      Function, flags(Variadic), std::nullopt, fx(MayFail, ReadsWorld, WritesWorld, ReadsPlaces, WritesPlaces)) \
    /**
     * A local storage location. This distinguishes SSA values from the legitimate user-defined variables.
     */ \
    X(LocalPlace, "core.local_place", operands(consume(anyType())), anyType(), \
      None, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Retrieves the value from a place.
     *
     * A load of a conditional field fails if the field is unset. Whether a field is conditional is a property of the package, so every load may fail here, and the backend drops the check for a field that is always present.
     */ \
    X(Load, "core.load", operands(borrow(anyType())), anyType(), \
      None, flags(), std::nullopt, fx(MayFail, ReadsPlaces)) \
    /**
     * Stores the value into a place.
     */ \
    X(Store, "core.store", operands(borrow(anyType()), consume(anyType())), fixedType(TypeKind::Void), \
      None, flags(), std::nullopt, fx(WritesPlaces)) \
    /**
     * Creates a tuple with the provided operands.
     *
     * Operands are the elements, in order; the result is the tuple of their types.
     */ \
    X(Tuple, "core.tuple", operands(), fixedType(TypeKind::Tuple), \
      None, flags(Pure, Variadic), std::nullopt, fx()) \
    /**
     * Creates a boolean.
     */ \
    X(BoolConstant, "core.bool_constant", operands(), fixedType(TypeKind::Bool), \
      BoolLiteral, flags(Pure), std::nullopt, fx()) \
    /**
     * Creates a string.
     */ \
    X(StringConstant, "core.string_constant", operands(), fixedType(TypeKind::String), \
      StringLiteral, flags(Pure), std::nullopt, fx()) \
    /**
     * Creates a bytes constant.
     */ \
    X(BytesConstant, "core.bytes_constant", operands(), fixedType(TypeKind::Bytes), \
      BytesLiteral, flags(Pure), std::nullopt, fx()) \
    /**
     * Storage of a field.
     *
     * Operand 0 is the unit being parsed, borrowed to address one of its fields as a place.
     */ \
    X(FieldPlace, "unit.field_place", operands(borrow(anyType())), anyType(), \
      Field, flags(), std::nullopt, fx(ReadsPlaces)) \
    /**
     * If-then-else. First operand is the condition. The payload contains two blocks for
     * the then/else results.
     *
     * Operand 0 is the condition; both successors are in the payload.
     */ \
    X(Branch, "core.branch", operands(borrow(fixedType(TypeKind::Bool))), fixedType(TypeKind::Void), \
      Branch, flags(Terminator), std::nullopt, fx()) \
    /**
     * An unconditional jump. Used, for example, in an if statement to jump to
     * the next block.
     */ \
    X(Jump, "core.jump", operands(), fixedType(TypeKind::Void), \
      Jump, flags(Terminator), std::nullopt, fx()) \
    /**
     * Checks for equality.
     *
     * Both operands have the same type, which the verifier checks against the comparable types.
     */ \
    X(Equal, "core.equal", operands(borrow(anyType()), borrow(anyType())), fixedType(TypeKind::Bool), \
      None, flags(Pure), std::nullopt, fx()) \
    /**
     * A reference to a global variable.
     */ \
    X(GlobalPlace, "core.global_place", operands(), anyType(), \
      Global, flags(), std::nullopt, fx(ReadsPlaces)) \
    /**
     * An integer constant. The result type gives its width and signedness.
     */ \
    X(IntConstant, "core.int_constant", operands(), fixedType(TypeKind::Integer), \
      IntegerLiteral, flags(Pure), std::nullopt, fx()) \
    /**
     * A constant for foreign values, such as hilti::Protocol.
     */ \
    X(ForeignConstant, "core.foreign_constant", operands(), fixedType(TypeKind::Opaque), \
      StringLiteral, flags(Pure), std::nullopt, fx()) \
    /**
     * A port constant.
     */ \
    X(PortConstant, "core.port_constant", operands(), fixedType(TypeKind::Opaque), \
      Port, flags(Pure), std::nullopt, fx()) \
    /**
     * Produces an empty set.
     */ \
    X(SetEmpty, "core.set_empty", operands(), fixedType(TypeKind::Set), \
      None, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Inserts an element into a set. Consumes the collection and returns the updated
     * set.
     */ \
    X(SetInsert, "core.set_insert", operands(consume(fixedType(TypeKind::Set)), consume(anyType())), sameAsOperand(), \
      None, flags(), std::nullopt, fx(Allocates)) \
    /**
     * Tells the runtime that it is done with input before the current cursor. Returns
     * new parser state.
     */ \
    X(ReleaseInput, "parser.release_input", operands(consume(fixedType(TypeKind::ParserState))), fixedType(TypeKind::ParserState), \
      None, flags(KeepsState), std::nullopt, fx(ReleasesInput, ChangesParserState)) \
    /**
     * Converts its operand to the result type by the rule its payload names. Each rule is one primitive step; the
     * frontend has already chosen it, so PIR never selects or ranks conversions.
     *
     * The rule decides which operand and result types are valid, which the verifier checks.
     */ \
    X(Convert, "core.convert", operands(borrow(anyType())), anyType(), \
      Conversion, flags(Pure), std::nullopt, fx()) \
    /**
     * Reads the value that the last `core.upsilon` targeting this Phi wrote into its shadow. Every path to a Phi must
     * write the shadow after the Phi's previous execution, and no path may write it twice without the Phi in between.
     * A Phi may appear anywhere in its function's body.
     */ \
    X(Phi, "core.phi", operands(), anyType(), \
      None, flags(), std::nullopt, fx(ReadsShadow)) \
    /**
     * Writes its operand into the shadow of the `core.phi` that its payload names. The target is not an operand and not
     * a use of the Phi's result. An affine operand is consumed.
     *
     * The operand has the target Phi's type, which the verifier checks.
     */ \
    X(Upsilon, "core.upsilon", operands(consume(anyType())), fixedType(TypeKind::Void), \
      Upsilon, flags(), std::nullopt, fx(WritesShadow)) \
    /**
     * Transfers control to the target of the case whose value equals the integer operand, or to the default target if
     * no case does. Several cases may share a target.
     */ \
    X(Switch, "core.switch", operands(borrow(fixedType(TypeKind::Integer))), fixedType(TypeKind::Void), \
      Switch, flags(Terminator), std::nullopt, fx()) \
    /**
     * Parses the bytes literal of its payload. Returns a tuple with the updated parser state and the literal.
     *
     * Fails at the end of input or its bound with `expected N bytes for bytes literal "L" (A available)`, and with
     * `expected bytes literal "L" but input starts with "I"` on other input.
     */ \
    X(ExpectBytes, "parser.expect_bytes", operands(consume(fixedType(TypeKind::ParserState))), stateAndBytes(), \
      BytesLiteral, flags(StateInTuple), KExpectBytesContract, fx(ReadsInput, ChangesParserState, MaySuspend, MayFail)) \
    /**
     * Ends the parser function with a parse error whose description is its string operand.
     */ \
    X(Fail, "parser.fail", operands(consume(fixedType(TypeKind::ParserState)), borrow(fixedType(TypeKind::String))), fixedType(TypeKind::Void), \
      None, flags(Terminator, ParserOnly), std::nullopt, fx(MayFail)) \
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
    X(MatchRegExp, "parser.match_regexp", operands(consume(fixedType(TypeKind::ParserState))), stateAndBytes(), \
      RegExp, flags(StateInTuple), KMatchRegExpContract, fx(ReadsInput, ChangesParserState, Allocates, MaySuspend, MayFail)) \
    /**
     * Consumes the longest run of bytes that are in the set of its payload, and returns a tuple with the updated parser
     * state and the run. The run ends at the first byte outside the set, at the end of input, or at the bound. An empty
     * run fails with `failed to match regular expression` if the payload says that a run needs a byte.
     *
     * It is `parser.match_regexp` of a single byte class repeated, without the matcher.
     *
     * A scan reads input as a match does, but has no matcher to allocate.
     */ \
    X(ScanBytes, "parser.scan_bytes", operands(consume(fixedType(TypeKind::ParserState))), stateAndBytes(), \
      ScanBytes, flags(StateInTuple), KMatchRegExpContract, fx(ReadsInput, ChangesParserState, MaySuspend, MayFail)) \
    /**
     * Looks at the input without consuming it, and returns an `int64` that tells which literal of its payload the input
     * starts with: `k` in 1..n is the index of the longest literal that matches, `0` is no match, and `-1` is the end
     * of input with no byte available. It waits until the longest literal's length is available or the input ends, and
     * an active byte bound ends the input. Its only failure is a gap. Borrows the parser state.
     *
     * A peek reads input and waits for it like a read, but consumes nothing.
     */ \
    X(PeekLiterals, "parser.peek_literals", operands(borrow(fixedType(TypeKind::ParserState))), exactInteger(64, Signedness::Signed), \
      LiteralSet, flags(), KPeekLiteralsContract, fx(ReadsInput, MaySuspend, MayFail)) \
    /**
     * The offset of the cursor of its parser state, as a `uint64`. Borrows the parser state.
     */ \
    X(Offset, "parser.offset", operands(borrow(fixedType(TypeKind::ParserState))), exactInteger(64, Signedness::Unsigned), \
      None, flags(), std::nullopt, fx()) \
    /**
     * Passes its parser state through, unless the state's offset equals its second operand, a `uint64` offset that was
     * read earlier. Then it fails with `loop body did not change input position, possible infinite loop`.
     *
     * The offset is a `uint64`, which the verifier checks.
     */ \
    X(RequireProgress, "parser.require_progress", operands(consume(fixedType(TypeKind::ParserState)), borrow(exactInteger(64, Signedness::Unsigned))), fixedType(TypeKind::ParserState), \
      None, flags(KeepsState), std::nullopt, fx(ChangesParserState, MayFail))
// clang-format on

/**
 * A PIR instruction's operation
 *
 * @ingroup pir_opcodes
 */
enum class Opcode {
#define PIR_OPCODE_NAME(name, ...) name,
    PIR_OPCODES(PIR_OPCODE_NAME)
#undef PIR_OPCODE_NAME
};

struct OpcodeSchema {
    Opcode opcode;
    std::string_view spelling;
    Operands operands;
    TypeConstraint result_type;
    PayloadKind payload_kind;
    bool is_terminator;
    bool is_pure;
    bool variadic = false;
    bool parser_only = false;
    StateFlow state_flow = StateFlow::None;
    /** Absent means the opcode has no parser-input outcome contract at all. */
    std::optional<ParserOperationContract> parser_contract;
    OperationEffects effects;

    constexpr size_t operandCount() const { return operands.count; }

    /** The operand at `index`; a variadic opcode's last operand covers the rest. */
    constexpr const OperandSpec& operand(size_t index) const {
        return operands.specs[std::min<size_t>(index, operands.count - 1)];
    }
};

namespace detail {

inline constexpr size_t KOpcodeCount = 0
#define PIR_OPCODE_COUNT(...) +1
    PIR_OPCODES(PIR_OPCODE_COUNT)
#undef PIR_OPCODE_COUNT
    ;

inline constexpr std::array<OpcodeSchema, KOpcodeCount> KSchemas{{
#define PIR_OPCODE_SCHEMA(name, spelling_, ops, result, payload, flags_, contract, effects_)                           \
    OpcodeSchema{.opcode = Opcode::name,                                                                               \
                 .spelling = spelling_,                                                                                \
                 .operands = ops,                                                                                      \
                 .result_type = result,                                                                                \
                 .payload_kind = PayloadKind::payload,                                                                 \
                 .is_terminator = flags_.terminator,                                                                   \
                 .is_pure = flags_.pure,                                                                               \
                 .variadic = flags_.variadic,                                                                          \
                 .parser_only = flags_.parser_only,                                                                    \
                 .state_flow = flags_.state_flow,                                                                      \
                 .parser_contract = contract,                                                                          \
                 .effects = effects_},
    PIR_OPCODES(PIR_OPCODE_SCHEMA)
#undef PIR_OPCODE_SCHEMA
}};

constexpr bool schemasMatchOpcodes() {
    for ( size_t i = 0; i < KSchemas.size(); ++i ) {
        if ( static_cast<size_t>(KSchemas[i].opcode) != i )
            return false;
    }

    return true;
}

static_assert(schemasMatchOpcodes());

} // namespace detail

/** Returns no schema for an unrecognized opcode. */
constexpr const OpcodeSchema* schemaFor(Opcode opcode) {
    auto index = static_cast<size_t>(opcode);
    if ( index >= detail::KSchemas.size() )
        return nullptr;

    return &detail::KSchemas[index];
}

/** An unrecognized opcode may do anything. */
constexpr OperationEffects effectsFor(Opcode opcode) {
    if ( const auto* schema = schemaFor(opcode) )
        return schema->effects;

    return {.reads_input = true,
            .changes_parser_state = true,
            .allocates = true,
            .publishes = true,
            .may_suspend = true,
            .may_fail = true};
}

} // namespace spicy::detail::pir::ir
