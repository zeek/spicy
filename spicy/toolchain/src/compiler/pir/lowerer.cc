// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <algorithm>
#include <iostream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <hilti/ast/ast-context.h>
#include <hilti/ast/attribute.h>
#include <hilti/ast/ctors/bool.h>
#include <hilti/ast/ctors/bytes.h>
#include <hilti/ast/ctors/coerced.h>
#include <hilti/ast/ctors/integer.h>
#include <hilti/ast/ctors/null.h>
#include <hilti/ast/ctors/port.h>
#include <hilti/ast/ctors/regexp.h>
#include <hilti/ast/ctors/string.h>
#include <hilti/ast/ctors/tuple.h>
#include <hilti/ast/ctors/vector.h>
#include <hilti/ast/declarations/constant.h>
#include <hilti/ast/declarations/function.h>
#include <hilti/ast/declarations/global-variable.h>
#include <hilti/ast/declarations/local-variable.h>
#include <hilti/ast/declarations/module.h>
#include <hilti/ast/declarations/parameter.h>
#include <hilti/ast/declarations/property.h>
#include <hilti/ast/declarations/type.h>
#include <hilti/ast/expressions/assign.h>
#include <hilti/ast/expressions/coerced.h>
#include <hilti/ast/expressions/ctor.h>
#include <hilti/ast/expressions/keyword.h>
#include <hilti/ast/expressions/logical-not.h>
#include <hilti/ast/expressions/member.h>
#include <hilti/ast/expressions/move.h>
#include <hilti/ast/expressions/name.h>
#include <hilti/ast/expressions/resolved-operator.h>
#include <hilti/ast/function.h>
#include <hilti/ast/operator.h>
#include <hilti/ast/operators/set.h>
#include <hilti/ast/operators/string.h>
#include <hilti/ast/operators/vector.h>
#include <hilti/ast/statements/block.h>
#include <hilti/ast/statements/comment.h>
#include <hilti/ast/statements/declaration.h>
#include <hilti/ast/statements/expression.h>
#include <hilti/ast/statements/if.h>
#include <hilti/ast/statements/return.h>
#include <hilti/ast/statements/set_location.h>
#include <hilti/ast/types/any.h>
#include <hilti/ast/types/bool.h>
#include <hilti/ast/types/bytes.h>
#include <hilti/ast/types/enum.h>
#include <hilti/ast/types/function.h>
#include <hilti/ast/types/integer.h>
#include <hilti/ast/types/library.h>
#include <hilti/ast/types/name.h>
#include <hilti/ast/types/reference.h>
#include <hilti/ast/types/regexp.h>
#include <hilti/ast/types/set.h>
#include <hilti/ast/types/string.h>
#include <hilti/ast/types/tuple.h>
#include <hilti/ast/types/vector.h>
#include <hilti/ast/types/void.h>
#include <hilti/base/util.h>

#include <spicy/ast/declarations/hook.h>
#include <spicy/ast/declarations/unit-hook.h>
#include <spicy/ast/operators/unit.h>
#include <spicy/ast/statements/print.h>
#include <spicy/ast/types/unit-items/field.h>
#include <spicy/ast/types/unit-items/property.h>
#include <spicy/ast/types/unit-items/switch.h>
#include <spicy/ast/types/unit-items/unit-hook.h>
#include <spicy/ast/types/unit.h>
#include <spicy/ast/visitor.h>
#include <spicy/compiler/detail/codegen/grammar.h>
#include <spicy/compiler/detail/codegen/productions/ctor.h>
#include <spicy/compiler/detail/codegen/productions/look-ahead.h>
#include <spicy/compiler/detail/codegen/productions/while.h>
#include <spicy/compiler/detail/pir/ir/builder.h>
#include <spicy/compiler/detail/pir/lowerer.h>

using hilti::util::fmt;

namespace spicy::detail::pir {

namespace {

// The named enums that procedural code passes to the runtime, by the enum's name. Their labels are native constants.
bool isNativeEnum(const hilti::ID& enum_id) { return enum_id == hilti::ID("hilti::Protocol"); }

// The PIR transport of a runtime protocol, if a port of that protocol can be a constant.
std::optional<ir::Transport> portTransport(hilti::rt::Protocol protocol) {
    if ( protocol == hilti::rt::Protocol::TCP )
        return ir::Transport::TCP;
    if ( protocol == hilti::rt::Protocol::UDP )
        return ir::Transport::UDP;
    if ( protocol == hilti::rt::Protocol::ICMP )
        return ir::Transport::ICMP;
    return std::nullopt;
}

// The width and signedness of a HILTI integer type, whether or not PIR supports that width.
std::optional<ir::IntegerType> integerType(const hilti::UnqualifiedType* type) {
    if ( const auto* integer = type->tryAs<hilti::type::UnsignedInteger>() )
        return ir::IntegerType{.width = static_cast<uint8_t>(integer->width()), .signedness = ir::Signedness::Unsigned};
    if ( const auto* integer = type->tryAs<hilti::type::SignedInteger>() )
        return ir::IntegerType{.width = static_cast<uint8_t>(integer->width()), .signedness = ir::Signedness::Signed};
    return std::nullopt;
}

UnsupportedFeature unsupported(const std::string& feature, std::string reason, const hilti::Location& loc) {
    return UnsupportedFeature{.feature = feature, .reason = std::move(reason), .location = loc};
}

// Collects candidate roots for lowering PIR, as well as marking known
// unsupported constructs.
struct VisitorRoots : public visitor::PreOrder {
    RootDiscovery discovery;

    // Declarations of HILTI library modules, and of modules that already have an implementation elsewhere, are not
    // lowered: only the Spicy modules of this compilation are.
    static bool skipsImplementation(hilti::Declaration* n) {
        auto* m = n->parent<hilti::declaration::Module>();
        return m && (m->skipImplementation() || m->uid().parse_extension != ".spicy");
    }

    void operator()(hilti::declaration::Function* n) final {
        if ( skipsImplementation(n) )
            return;

        switch ( n->linkage() ) {
            case hilti::declaration::Linkage::PreInit:
                discovery.initializers.emplace_back(n, ir::InitPhase::PreInit);
                return;
            case hilti::declaration::Linkage::Init: discovery.initializers.emplace_back(n, ir::InitPhase::Init); return;
            default: break;
        }

        if ( n->isPublic() )
            discovery.roots.push_back(n);
    }

    void operator()(hilti::declaration::Module* n) final {
        for ( auto* property : n->moduleProperties("%cxx-include") ) {
            auto* expr = property->expression();
            auto* ctor = expr ? expr->tryAs<hilti::expression::Ctor>() : nullptr;
            auto* str = ctor ? ctor->ctor()->tryAs<hilti::ctor::String>() : nullptr;
            if ( ! str ) {
                if ( ! discovery.unrepresented_content )
                    discovery.unrepresented_content = unsupported(fmt("module '%s'", std::string(n->id())),
                                                                  "%cxx-include must be a constant string",
                                                                  property->meta().location());
                continue;
            }

            discovery.cxx_includes.emplace_back(str->value());
        }

        // The PIR backend has no module initialization, so top-level statements must select the legacy output.
        if ( ! n->skipImplementation() && ! n->statements()->statements().empty() && ! discovery.unrepresented_content )
            discovery.unrepresented_content = unsupported(fmt("module '%s'", std::string(n->id())),
                                                          "module initialization is not supported yet",
                                                          n->meta().location());
    }

    void operator()(hilti::declaration::Type* n) final {
        auto* unit = n->type()->type()->tryAs<type::Unit>();
        if ( ! unit ) {
            if ( n->isPublic() && ! skipsImplementation(n) && ! discovery.unrepresented_content )
                discovery.unrepresented_content = unsupported(fmt("public type '%s'", std::string(n->id())),
                                                              "only parser unit types are supported yet",
                                                              n->meta().location());
            return;
        }

        // Aliases may have different linkage than what they alias.
        bool is_public = n->type()->alias() ? n->isPublic() : unit->isPublic();

        if ( ! n->type()->alias() && ! skipsImplementation(n) )
            discovery.unit_declarations.push_back(n);

        if ( is_public && ! skipsImplementation(n) )
            discovery.roots.push_back(n);
    }

    // External hooks; they apply to a lowered unit whose type they name.
    void operator()(spicy::declaration::UnitHook* n) final {
        if ( ! skipsImplementation(n) )
            discovery.unit_hooks.push_back(n);
    }

    void operator()(hilti::declaration::GlobalVariable* n) final {
        if ( ! skipsImplementation(n) )
            discovery.globals.push_back(n);
    }

    void operator()(hilti::declaration::Constant* n) final {
        if ( n->isPublic() && ! skipsImplementation(n) && ! discovery.unrepresented_content )
            discovery.unrepresented_content = unsupported(fmt("public constant '%s'", std::string(n->id())),
                                                          "constants are not supported yet",
                                                          n->meta().location());
    }
};

} // namespace

ir::SourceSpanId internSpan(ir::Package& package, const hilti::Location& loc) {
    if ( ! loc )
        return {};

    auto file = package.sourceManager().internFile(loc.file());
    return package.sourceManager().addSpan(ir::SourceSpan{
        .file = file,
        .begin_line = loc.from(),
        .begin_column = loc.fromCharacter(),
        .end_line = loc.to(),
        .end_column = loc.toCharacter(),
    });
}

namespace {

struct UnitInfo {
    ir::TypeDeclId declaration;
    std::unordered_map<std::string, ir::DeclId> fields;
};

// A unit object that procedural code names: the unit value, and the unit it is a value of.
struct UnitRef {
    ir::InstId value;
    const UnitInfo* info = nullptr;
    bool is_self = false; /**< true for the unit being parsed */
};

// A Spicy variable seen by procedural code. A place-backed variable reads and writes through `value`;
// otherwise `value` is the immutable SSA value of a by-value parameter.
struct Variable {
    ir::InstId value;
    bool is_place = false;
};

enum class FieldForm { Integer, Bytes, Vector, Unit, Literal, RegExp };

// What a look-ahead loop decides on: the literals of both alternatives, and the one-based indices that each leads to.
struct LookAheadSpec {
    std::vector<std::string> literals;
    std::vector<uint64_t> body; /**< literals that start another element */
    std::vector<uint64_t> exit; /**< literals that end the loop */
    bool eod_exits = false;     /**< whether the end of input ends the loop instead of failing it */
};

struct FieldSpec {
    type::unit::item::Field* source = nullptr;
    FieldForm form = FieldForm::Integer;
    uint8_t width = 0;
    ir::Signedness signedness = ir::Signedness::Unsigned;
    hilti::Expression* size = nullptr;       /**< the `&size` of a vector or bytes */
    hilti::Location size_location;           /**< where that `&size` is, which legacy reports when it is not consumed */
    hilti::Location type_location;           /**< where the field's type is, which legacy reports for an integer read */
    std::string literal;                     /**< the bytes that a literal field expects */
    bool anonymous = false;                  /**< a literal without a name, which nothing can refer to */
    std::vector<ir::RegExpPattern> patterns; /**< the patterns of a regexp field */
    bool no_sub = true;                      /**< whether a regexp field needs no capture groups */
    type::Unit* child = nullptr;             /**< the unit of a vector's elements or of a sub-unit */
    std::optional<LookAheadSpec> look_ahead; /**< a vector without a &size ends where look-ahead says */
    ir::DeclId declaration;
    ir::TypeId type;
    std::vector<spicy::declaration::Hook*> source_hooks; /**< hooks written inside the field */
    std::vector<ir::FunctionId> hooks;                   /**< run in order once the field is published */
};

// An item of a unit or of a switch case: a field, by index into the unit's fields, or a switch.
struct ItemSpec {
    std::optional<size_t> field;
    std::optional<size_t> switch_; /**< by index into the unit's switches */
};

struct CaseSpec {
    std::vector<hilti::Expression*> values; /**< the values that select the case */
    std::vector<uint64_t> tokens;           /**< for look-ahead, the one-based literals that select it */
    bool is_default = false;
    std::vector<ItemSpec> items;
    hilti::Location location;
};

struct SwitchSpec {
    type::unit::item::Switch* source = nullptr;
    hilti::Expression* control = nullptr; /**< absent for a switch by look-ahead */
    std::vector<std::string> literals;    /**< for look-ahead, the literals that tell the cases apart */
    std::vector<CaseSpec> cases;
};

struct UnitSpec {
    [[gnu::used]] void dump() const;

    hilti::declaration::Type* source = nullptr;
    type::Unit* unit = nullptr;
    std::string feature;
    std::vector<FieldSpec> fields; /**< every field item, in source order; fields in cases may share a name */
    std::vector<SwitchSpec> switches;
    std::vector<ItemSpec> items; /**< the unit's top-level items */
    ir::TypeDeclId declaration;
    ir::FunctionId function;
    std::optional<ir::TypeId> context;      /**< the tuple type of the unit's shared `%context` */
    std::vector<std::string> context_names; /**< the names of the context's elements */
    std::string context_type_name;          /**< the declared name of the context's type, if it has one */
    std::vector<std::pair<std::string, spicy::declaration::Hook*>> source_hooks; /**< `on %init` and the like */
    std::vector<ir::FunctionId> init_hooks; /**< run in order before the first field */
    std::vector<ir::FunctionId> hooks;      /**< run in order once the unit is complete */
};

void UnitSpec::dump() const {
    std::cerr << fmt("%s, declaration %u, function %u\n", feature, declaration.index, function.index);
    for ( const auto& field : fields )
        std::cerr << fmt("  %s: field %u\n", field.source->id().local().str(), field.declaration.index);
}

class Lowerer {
public:
    Lowerer(const RootDiscovery& discovery, ir::Package& package)
        : _package(package), _builder(package.builder()), _discovery(discovery) {}

    std::optional<UnsupportedFeature> run(std::vector<TargetBinding>& bindings);

private:
    struct Body {
        [[gnu::used]] void dump() const;

        ir::RegionId region;
        ir::BlockId block;
        std::string feature;
        bool open = true;
        std::unordered_map<const hilti::Declaration*, Variable> variables;
        std::unordered_set<const hilti::Declaration*> moved;
        std::optional<ir::InstId> self;
        bool self_complete = false;
        std::optional<ir::InstId> context;
        const std::vector<std::string>* context_names = nullptr;
    };

    bool _reject(const std::string& feature, std::string reason, const hilti::Location& loc) {
        if ( ! _failure )
            _failure = unsupported(feature, std::move(reason), loc);

        return false;
    }

    bool _reject(std::string reason, const hilti::Location& loc) {
        return _reject(_body.feature, std::move(reason), loc);
    }

    std::nullopt_t _unsupported(const std::string& feature, std::string reason, const hilti::Location& loc) {
        _reject(feature, std::move(reason), loc);
        return std::nullopt;
    }

    std::nullopt_t _unsupported(std::string reason, const hilti::Location& loc) {
        return _unsupported(_body.feature, std::move(reason), loc);
    }

    // A step that fails must have recorded why, or the caller would take the partial package as lowered.
    const std::optional<UnsupportedFeature>& _failed() const {
        if ( ! _failure )
            hilti::logger().internalError("PIR lowering failed without recording an unsupported feature");

        return _failure;
    }

    ir::Package& _package;
    ir::Builder _builder;
    const RootDiscovery& _discovery;
    std::optional<UnsupportedFeature> _failure;
    Body _body;

    void _bind(const hilti::Declaration* decl, Variable variable) { _body.variables.emplace(decl, variable); }

    bool _lowerStatement(hilti::Statement* stmt);

    // Lowers statements in order. Once control has left the current path, any further statement is unreachable.
    template<typename Statements>
    bool _lowerStatements(const Statements& statements) {
        for ( auto* stmt : statements ) {
            if ( ! _body.open )
                return _reject("statements after a return are not supported", stmt->meta().location());
            if ( ! _lowerStatement(stmt) )
                return false;
        }

        return true;
    }

    // Ends the body with `core.return` when it falls off the end, which only a function without a result may do.
    void _returnVoidIfOpen(ir::SourceSpanId span) {
        if ( ! _body.open )
            return;

        _builder.addReturnVoid(_body.block, span);
        _body.open = false;
    }

    std::optional<ir::InstId> _lower(hilti::Expression* expr) {
        if ( auto* ctor_expr = expr->tryAs<hilti::expression::Ctor>() )
            return _lowerCtor(ctor_expr->ctor(), expr->meta().location());

        if ( auto* name = expr->tryAs<hilti::expression::Name>() ) {
            // Labels of a native enum name the native constant, whether or not they resolve to a declaration.
            if ( isNativeEnum(name->id().namespace_()) )
                return _lowerForeignConstant(name);
            return _read(name);
        }

        if ( auto* keyword = expr->tryAs<hilti::expression::Keyword>();
             keyword && keyword->kind() == hilti::expression::keyword::Kind::Scope )
            return _lowerLinkedArtifactScope(expr->meta().location());

        // A move hands over the value it names. The place it came from is not read again by the program.
        if ( auto* moved = expr->tryAs<hilti::expression::Move>() )
            return _lower(moved->expression());

        if ( auto* negation = expr->tryAs<hilti::expression::LogicalNot>() ) {
            auto operand = _lower(negation->expression());
            if ( ! operand )
                return std::nullopt;

            auto span = internSpan(_package, expr->meta().location());
            auto false_ = _builder.addBoolConstant(_body.block, false, span);
            return _builder.addEqual(_body.block, *operand, false_, span);
        }

        if ( auto* op = expr->tryAs<hilti::expression::ResolvedOperator>() ) {
            if ( op->kind() == hilti::operator_::Kind::Call )
                return _lowerCall(op);
            if ( op->kind() == hilti::operator_::Kind::Equal )
                return _lowerEqual(op);
            if ( op->kind() == hilti::operator_::Kind::Unequal ) {
                auto equal = _lowerEqual(op);
                if ( ! equal )
                    return std::nullopt;

                auto span = internSpan(_package, expr->meta().location());
                auto false_ = _builder.addBoolConstant(_body.block, false, span);
                return _builder.addEqual(_body.block, *equal, false_, span);
            }
            // The frontend has resolved each container operation to its own operator, which is what identifies it.
            if ( auto* push_back = op->tryAs<hilti::operator_::vector::PushBack>() )
                return _lowerVectorPushBack(push_back);
            if ( auto* reserve = op->tryAs<hilti::operator_::vector::Reserve>() )
                return _lowerVectorReserve(reserve);
            if ( auto* add = op->tryAs<hilti::operator_::set::Add>() )
                return _lowerSetInsert(add);
            if ( op->isA<hilti::operator_::string::Modulo>() )
                return _lowerFormat(op);
            if ( op->kind() == hilti::operator_::Kind::MemberCall )
                return _unsupported("unsupported method call", expr->meta().location());
            if ( op->kind() == hilti::operator_::Kind::Member ) {
                if ( auto* member = _contextMember(op) ) {
                    auto element = _contextElement(member, op->meta().location());
                    if ( ! element )
                        return std::nullopt;

                    return _builder.addTupleGet(_body.block,
                                                _builder.addLoad(_body.block,
                                                                 *_body.context,
                                                                 internSpan(_package, expr->meta().location())),
                                                *element,
                                                internSpan(_package, expr->meta().location()));
                }

                auto place = _fieldPlace(op);
                if ( ! place )
                    return std::nullopt;
                return _load(*place, op->meta().location());
            }
            return _lowerSum(op);
        }

        if ( auto* coerced = expr->tryAs<hilti::expression::Coerced>() )
            return _lowerCoerced(coerced);

        return _unsupported("unsupported expression", expr->meta().location());
    }

    std::optional<ir::InstId> _lowerCtor(hilti::Ctor* ctor, const hilti::Location& loc);

    // `set += element` on a local set. The insertion is stored back into the set's place, as for `push_back`.
    std::optional<ir::InstId> _lowerSetInsert(hilti::operator_::set::Add* op) {
        return _lowerAppend(op, op->op0(), op->op1(), ir::TypeKind::Set);
    }

    // `push_back` on a local vector appends to the vector in its place, so the place is stored again.
    std::optional<ir::InstId> _lowerVectorPushBack(hilti::operator_::vector::PushBack* op) {
        auto args = _methodArguments(op);
        if ( ! args || args->size() != 1 )
            return _unsupported("unsupported method call", op->meta().location());

        return _lowerAppend(op, op->op0(), (*args)[0], ir::TypeKind::Vector);
    }

    // `reserve` only changes capacity, which no value observes, so it leaves no operation behind.
    std::optional<ir::InstId> _lowerVectorReserve(hilti::operator_::vector::Reserve* op) {
        auto loc = op->meta().location();
        auto args = _methodArguments(op);
        if ( ! args || args->size() != 1 )
            return _unsupported("unsupported method call", loc);

        // The receiver must be a place this lowering addresses. Dropping the capacity operation must not drop
        // the receiver's evaluation, nor an access that legacy execution would make.
        auto receiver = _place(op->op0());
        if ( ! receiver )
            return std::nullopt;

        // Only a plain integer literal has no effects; any other expression is evaluated, once, in order.
        if ( ! _isIntegerLiteral((*args)[0]) ) {
            auto capacity = _lower((*args)[0]);
            if ( ! capacity )
                return std::nullopt;
        }
        return _builder.addTuple(_body.block, {}, internSpan(_package, loc));
    }

    // Appends `element` to the container that `receiver` names, which must be a place that holds a container of
    // `kind`. The receiver's place comes first, then the element, so the append sees every earlier effect.
    std::optional<ir::InstId> _lowerAppend(hilti::Node* op,
                                           hilti::Expression* receiver,
                                           hilti::Expression* element,
                                           ir::TypeKind kind) {
        auto loc = op->meta().location();
        auto place = _place(receiver);
        if ( ! place )
            return std::nullopt;

        auto value = _lower(element);
        if ( ! value )
            return std::nullopt;

        // The element is evaluated before the container is read, so the append sees every earlier effect.
        auto container = _load(*place, loc);
        if ( ! container )
            return std::nullopt;

        auto container_type = _package.inst(*container).result_type;
        if ( ! _package.isValid(container_type) || _package.type(container_type).kind != kind ||
             _package.type(container_type).type_arguments.size() != 1 ||
             _package.type(container_type).type_arguments[0] != _package.inst(*value).result_type )
            return _unsupported("the element must have the container's element type", loc);

        auto span = internSpan(_package, loc);
        auto appended = kind == ir::TypeKind::Vector ? _builder.addVectorAppend(_body.block, *container, *value, span) :
                                                       _builder.addSetInsert(_body.block, *container, *value, span);
        return _builder.addStore(_body.block, *place, appended, span);
    }

    // The arguments of a method call, which the frontend gathers into a tuple.
    static std::optional<std::vector<hilti::Expression*>> _methodArguments(hilti::expression::ResolvedOperator* op) {
        auto* ctor = op->op2() ? op->op2()->tryAs<hilti::expression::Ctor>() : nullptr;
        auto* tuple = ctor ? ctor->ctor()->tryAs<hilti::ctor::Tuple>() : nullptr;
        if ( ! tuple )
            return std::nullopt;

        std::vector<hilti::Expression*> args;
        for ( auto* arg : tuple->value() )
            args.push_back(arg);
        return args;
    }

    // Whether `expr` is an integer literal, possibly coerced. Other constructors can contain expressions with
    // effects, such as calls, so they are not assumed to be effect-free.
    static bool _isIntegerLiteral(hilti::Expression* expr) {
        auto* ctor = _literalCtor(expr);
        return ctor && (ctor->isA<hilti::ctor::SignedInteger>() || ctor->isA<hilti::ctor::UnsignedInteger>());
    }

    // A coercion that the frontend inserted, as one explicit conversion.
    std::optional<ir::InstId> _lowerCoerced(hilti::expression::Coerced* coerced);

    // `"..." % (a, b)`: the runtime formats the values of a tuple constructor into the string.
    std::optional<ir::InstId> _lowerFormat(hilti::expression::ResolvedOperator* op);

    // `==` on two values of the same integer or bool type, which the PIR verifier restricts to the same types.
    std::optional<ir::InstId> _lowerEqual(hilti::expression::ResolvedOperator* op) {
        auto lhs = _lower(op->op0());
        if ( ! lhs )
            return std::nullopt;

        auto rhs = _lower(op->op1());
        if ( ! rhs )
            return std::nullopt;

        auto type = _package.inst(*lhs).result_type;
        if ( type != _package.inst(*rhs).result_type )
            return _unsupported("only operands of the same type can be compared", op->meta().location());

        if ( ! _package.isValid(type) )
            return _unsupported("only integers and bools can be compared", op->meta().location());
        switch ( _package.type(type).kind ) {
            case ir::TypeKind::Integer:
            case ir::TypeKind::Bool: break;
            default: return _unsupported("only integers and bools can be compared", op->meta().location());
        }

        return _builder.addEqual(_body.block, *lhs, *rhs, internSpan(_package, op->meta().location()));
    }

    std::optional<ir::InstId> _lowerSum(hilti::expression::ResolvedOperator* op) {
        if ( op->kind() != hilti::operator_::Kind::Sum )
            return _unsupported("only signed-integer addition is supported", op->meta().location());

        auto integer = integerType(op->result()->type());
        if ( ! integer || ! ir::isIntegerWidth(integer->width) )
            return _unsupported("only integer addition is supported", op->meta().location());
        auto result = _builder.integerType(integer->width, integer->signedness);

        auto lhs = _lower(op->op0());
        if ( ! lhs )
            return std::nullopt;

        auto rhs = _lower(op->op1());
        if ( ! rhs )
            return std::nullopt;

        if ( _package.inst(*lhs).result_type != result || _package.inst(*rhs).result_type != result )
            return _unsupported("only operands of the sum's type can be added", op->meta().location());

        return _builder.addAdd(_body.block, *lhs, *rhs, internSpan(_package, op->meta().location()));
    }

    std::optional<ir::InstId> _read(hilti::expression::Name* name) {
        auto variable = _lookup(name);
        if ( ! variable )
            return std::nullopt;

        const auto& var = *variable;
        if ( ! var.is_place ) {
            // A native value that cannot be copied moves out of its variable, which may be read once. A second read
            // would need a copy.
            if ( _isNonCopyableOpaque(_package.inst(var.value).result_type) &&
                 ! _body.moved.insert(name->resolvedDeclaration()).second )
                return _unsupported("reading a mutable foreign value by copy", name->meta().location());

            return var.value;
        }
        return _load(var.value, name->meta().location());
    }

    // Reading a place copies its value, which a native type that declares no copy behavior cannot do.
    std::optional<ir::InstId> _load(ir::InstId place, const hilti::Location& loc) {
        auto type = _package.inst(place).result_type;
        if ( _package.isValid(type) && _package.type(type).kind == ir::TypeKind::Place )
            type = _package.type(type).type_arguments[0];
        if ( _isNonCopyableOpaque(type) )
            return _unsupported("reading a mutable foreign value by copy", loc);
        return _builder.addLoad(_body.block, place, internSpan(_package, loc));
    }

    bool _isNonCopyableOpaque(ir::TypeId type) const {
        if ( ! _package.isValid(type) || _package.type(type).kind != ir::TypeKind::Opaque )
            return false;

        const auto& decl = _package.typeDecl(_package.type(type).declaration);
        return ! decl.opaque || ! decl.opaque->lifecycle || ! decl.opaque->lifecycle->copyable;
    }

    // The unit object that `expr` names: `self`, or a parameter that borrows a unit. A unit has no other form here, so
    // any other expression of unit type is unsupported rather than copied.
    std::optional<UnitRef> _unit(hilti::Expression* expr);

    // Whether `expr` is `self.context()`, the place of the unit's `%context` instance.
    static bool _isContextCall(hilti::Expression* expr) {
        auto* op = _uncoerce(expr)->tryAs<hilti::expression::ResolvedOperator>();
        if ( ! op ||
             ! (op->isA<spicy::operator_::unit::ContextConst>() || op->isA<spicy::operator_::unit::ContextNonConst>()) )
            return false;

        auto* self = op->op0()->tryAs<hilti::expression::Name>();
        return self && self->id() == hilti::ID("self");
    }

    // The element that `op` names if it is `self.context().<element>`.
    static hilti::expression::Member* _contextMember(hilti::expression::ResolvedOperator* op) {
        auto* member = op->op1() ? op->op1()->tryAs<hilti::expression::Member>() : nullptr;
        if ( ! member )
            return nullptr;

        auto* base = op->op0();
        while ( true ) {
            if ( auto* coerced = base->tryAs<hilti::expression::Coerced>() )
                base = coerced->expression();
            else if ( auto* inner = base->tryAs<hilti::expression::ResolvedOperator>();
                      inner && inner->kind() == hilti::operator_::Kind::Deref )
                base = inner->op0();
            else
                break;
        }

        return _isContextCall(base) ? member : nullptr;
    }

    std::optional<uint32_t> _contextElement(hilti::expression::Member* member, const hilti::Location& loc) {
        if ( ! _body.context )
            return _unsupported("the context is not available here", loc);

        for ( uint32_t i = 0; i < _body.context_names->size(); ++i )
            if ( (*_body.context_names)[i] == std::string(member->id()) )
                return i;

        return _unsupported(fmt("context element '%s' is not supported", std::string(member->id())), loc);
    }

    // Rebuild the context tuple with one element replaced.
    bool _storeContextElement(uint32_t index, ir::InstId value, const hilti::Location& loc) {
        auto span = internSpan(_package, loc);
        auto tuple = _builder.addLoad(_body.block, *_body.context, span);
        const auto& type = _package.type(_package.inst(tuple).result_type);
        if ( type.type_arguments[index] != _package.inst(value).result_type )
            return _reject("the value must have the type of the context element", loc);

        std::vector<ir::InstId> elements;
        elements.reserve(type.type_arguments.size());
        for ( uint32_t i = 0; i < type.type_arguments.size(); ++i )
            elements.push_back(i == index ? value : _builder.addTupleGet(_body.block, tuple, i, span));
        _builder.addStore(_body.block, *_body.context, _builder.addTuple(_body.block, std::move(elements), span), span);
        return true;
    }

    // `<unit>.<field>`, addressed through the unit object that the expression names.
    std::optional<ir::InstId> _fieldPlace(hilti::expression::ResolvedOperator* op) {
        auto* member = op->op1() ? op->op1()->tryAs<hilti::expression::Member>() : nullptr;
        if ( ! member )
            return _unsupported("only fields of a unit can be accessed here", op->meta().location());

        auto unit = _unit(op->op0());
        if ( ! unit )
            return std::nullopt;

        const auto& ref = *unit;
        // `self` may address unparsed fields. The field-read analysis rejects reads of unset ones.
        const auto& fields = ref.info->fields;
        auto field = fields.find(std::string(member->id()));
        if ( field == fields.end() )
            return _unsupported(fmt("field '%s' is not known", std::string(member->id())), op->meta().location());
        return _builder.addFieldPlace(_body.block,
                                      ref.value,
                                      field->second,
                                      internSpan(_package, op->meta().location()));
    }

    // The place an assignment or `inout` argument writes through; only variables and fields have one.
    std::optional<ir::InstId> _place(hilti::Expression* expr) {
        if ( auto* op = expr->tryAs<hilti::expression::ResolvedOperator>();
             op && op->kind() == hilti::operator_::Kind::Member )
            return _fieldPlace(op);

        auto* name = expr->tryAs<hilti::expression::Name>();
        if ( ! name )
            return _unsupported("only variables can be assigned or passed as inout arguments", expr->meta().location());

        auto variable = _lookup(name);
        if ( ! variable )
            return std::nullopt;

        const auto& var = *variable;
        if ( ! var.is_place )
            return _unsupported("only inout parameters and local variables can be written", expr->meta().location());
        return var.value;
    }

    std::optional<Variable> _lookup(hilti::expression::Name* name) {
        auto* declaration = name->resolvedDeclaration();
        if ( auto* global = declaration ? declaration->tryAs<hilti::declaration::GlobalVariable>() : nullptr )
            return _lookupGlobal(global, name->meta().location());

        auto it = _body.variables.find(name->resolvedDeclaration());
        if ( it == _body.variables.end() )
            return _unsupported(fmt("reference to '%s' is not supported", std::string(name->id())),
                                name->meta().location());
        return it->second;
    }

    // A constant of a native type, referred to by its spelling in the runtime.
    std::optional<ir::InstId> _lowerForeignConstant(hilti::expression::Name* name);
    ir::InstId _lowerLinkedArtifactScope(const hilti::Location& loc);

    // A module-level variable is addressed through a place created in the current block.
    std::optional<Variable> _lookupGlobal(hilti::declaration::GlobalVariable* decl, const hilti::Location& loc);

    std::optional<ir::InstId> _lowerCall(hilti::expression::ResolvedOperator* op);

    // Lowers the body of one arm of an `if`, starting at `start`. Yields the block the arm falls through from, or
    // nothing if the arm returns.
    bool _lowerArm(hilti::Statement* body, ir::BlockId start) {
        _body.block = start;
        _body.open = true;
        return ! body || _lowerStatement(body);
    }

    bool _lowerIf(hilti::statement::If* stmt);

    std::optional<ir::TypeId> _nativeEnum(const hilti::ID& enum_id) {
        if ( isNativeEnum(enum_id) )
            return _opaqueNative("hilti::rt::Protocol", true);
        return std::nullopt;
    }

    // The unit that a type names, if it names a lowered one, directly or through a name or a reference.
    const UnitInfo* _unitInfo(const hilti::UnqualifiedType* type) const {
        while ( type ) {
            if ( const auto* name = type->tryAs<hilti::type::Name>() )
                type = name->resolvedType();
            else if ( const auto* reference = type->tryAs<hilti::type::ValueReference>() )
                type = reference->dereferencedType()->type();
            else
                break;
        }

        const auto* unit = type ? type->tryAs<type::Unit>() : nullptr;
        auto it = unit ? _unit_info.find(unit) : _unit_info.end();
        return it == _unit_info.end() ? nullptr : &it->second;
    }

    // The PIR type of a Spicy type that procedural code can hold, if PIR can represent it yet.
    std::optional<ir::TypeId> _valueType(const hilti::UnqualifiedType* type) {
        if ( const auto* named = type->tryAs<hilti::type::Name>() ) {
            if ( auto native = _nativeEnum(named->id()) )
                return native;
            return named->resolvedType() ? _valueType(named->resolvedType()) : std::nullopt;
        }
        if ( type->isA<hilti::type::Enum>() ) {
            if ( auto native = _nativeEnum(type->typeID()) )
                return native;
            return std::nullopt;
        }
        if ( type->isA<hilti::type::Port>() )
            return _opaqueNative("hilti::rt::Port", true);
        if ( const auto* vector = type->tryAs<hilti::type::Vector>() ) {
            auto element = _valueType(vector->elementType()->type());
            if ( ! element || *element == _builder.voidType() )
                return std::nullopt;
            return _builder.vectorType(*element);
        }
        if ( const auto* set = type->tryAs<hilti::type::Set>() ) {
            auto element = _valueType(set->elementType()->type());
            if ( ! element || *element == _builder.voidType() )
                return std::nullopt;
            return _builder.setType(*element);
        }
        if ( const auto* tuple = type->tryAs<hilti::type::Tuple>() ) {
            std::vector<ir::TypeId> elements;
            for ( const auto* element : tuple->elements() ) {
                auto value = _valueType(element->type()->type());
                if ( ! value || *value == _builder.voidType() )
                    return std::nullopt;
                elements.push_back(*value);
            }
            return _builder.tupleType(std::move(elements));
        }
        if ( const auto* integer = type->tryAs<hilti::type::SignedInteger>();
             integer && ir::isIntegerWidth(integer->width()) )
            return _builder.integerType(integer->width(), ir::Signedness::Signed);
        if ( const auto* integer = type->tryAs<hilti::type::UnsignedInteger>();
             integer && ir::isIntegerWidth(integer->width()) )
            return _builder.integerType(integer->width(), ir::Signedness::Unsigned);
        if ( type->isA<hilti::type::Bool>() )
            return _builder.boolType();
        if ( type->isA<hilti::type::String>() )
            return _builder.stringType();
        if ( type->isA<hilti::type::Bytes>() )
            return _builder.bytesType();
        if ( type->isA<hilti::type::Void>() )
            return _builder.voidType();
        if ( const auto* library = type->tryAs<hilti::type::Library>() )
            return _opaque(library);
        return std::nullopt;
    }

    std::optional<ir::FunctionId> _function(hilti::declaration::Function* decl) {
        if ( auto it = _functions.find(decl); it != _functions.end() )
            return it->second;

        auto feature = fmt("function '%s'", std::string(decl->id()));
        auto* fn = decl->function();
        auto* ftype = fn->ftype();

        if ( fn->attributes()->find(hilti::attribute::kind::Cxxname) )
            return _unsupported(feature, "only ordinary functions can be lowered", decl->meta().location());
        if ( ftype->flavor() != hilti::type::function::Flavor::Function )
            return _unsupported(feature, "only ordinary functions are supported", decl->meta().location());
        if ( ftype->callingConvention() != hilti::type::function::CallingConvention::Standard )
            return _unsupported(feature, "only the standard calling convention is supported", decl->meta().location());
        if ( ! fn->body() )
            return _unsupported(feature, "functions without a body are not supported", decl->meta().location());

        const auto parameters = ftype->parameters();
        std::vector<ir::Parameter> types;
        for ( auto* param : parameters ) {
            auto type = _parameter(param, feature, decl->meta().location());
            if ( ! type )
                return std::nullopt;

            types.push_back(*type);
        }

        auto result = _valueType(ftype->result()->type());
        if ( ! result )
            return _unsupported(feature, "result type is not supported yet", decl->meta().location());

        auto span = internSpan(_package, decl->meta().location());
        auto id = _builder.createFunction(std::string(decl->id().local()), std::move(types), *result, span);
        _functions.emplace(decl, id);

        auto region = _package.function(id).root_region;
        auto block = _builder.createBlock(region);
        auto previous = std::exchange(_body, Body{.region = region, .block = block, .feature = feature});
        auto restore = hilti::util::scope_exit([&] { _body = std::move(previous); });
        for ( size_t i = 0; i < parameters.size(); ++i ) {
            auto* param = parameters[i];
            auto arg = _builder.addArgument(id, block, i, internSpan(_package, param->meta().location()));
            // A borrowed unit is the object itself, whatever the access, and not a place that holds one.
            _bind(param,
                  Variable{.value = arg,
                           .is_place =
                               param->kind() == hilti::parameter::Kind::InOut && ! _unitInfo(param->type()->type())});
        }

        if ( ! _lowerStatements(fn->body()->statements()) )
            return std::nullopt;

        // A void function may fall off its end; a value-returning one must end in a return.
        if ( _body.open && *result != _builder.voidType() )
            return _unsupported(feature,
                                "a function returning a value must end with a return",
                                decl->meta().location());

        _returnVoidIfOpen(span);

        return id;
    }

    // Gives a module-level variable its identity. Identities follow declaration order, which is the order that module
    // initialization runs in, so they are allocated before any initializer or function body refers to a variable.
    std::optional<ir::GlobalId> _declareGlobal(hilti::declaration::GlobalVariable* decl) {
        if ( auto it = _globals.find(decl); it != _globals.end() )
            return it->second;

        auto feature = fmt("global '%s'", std::string(decl->id()));
        auto type = _valueType(decl->type()->type());
        if ( ! type || *type == _builder.voidType() )
            return _unsupported(feature, "global type is not supported yet", decl->meta().location());
        if ( ! decl->init() )
            return _unsupported(feature,
                                "globals without an initializer are not supported yet",
                                decl->meta().location());

        auto id = _builder.createGlobal(std::string(decl->id().local()),
                                        *type,
                                        internSpan(_package, decl->meta().location()));
        _globals.emplace(decl, id);
        return id;
    }

    // Lowers a module-level variable once, after its identity exists. Its initializer is an ordinary function that
    // module initialization calls.
    std::optional<ir::GlobalId> _global(hilti::declaration::GlobalVariable* decl) {
        auto declared = _declareGlobal(decl);
        if ( ! declared )
            return std::nullopt;

        auto id = *declared;
        if ( ! _initialized_globals.insert(decl).second )
            return id;

        auto feature = fmt("global '%s'", std::string(decl->id()));
        auto span = internSpan(_package, decl->meta().location());
        auto type = _package.global(id).type;

        auto init = _builder.createFunction(fmt("%s_init", std::string(decl->id().local())),
                                            std::vector<ir::Parameter>{},
                                            type,
                                            span);
        auto region = _package.function(init).root_region;
        auto block = _builder.createBlock(region);
        auto previous = std::exchange(_body, Body{.region = region, .block = block, .feature = feature});
        auto restore = hilti::util::scope_exit([&] { _body = std::move(previous); });
        auto value = _lower(decl->init());
        if ( ! value )
            return std::nullopt;

        _builder.addReturn(block, *value, span);
        _builder.setGlobalInitializer(id, init);
        return id;
    }

    std::optional<ir::ForeignFunctionId> _foreignFunction(hilti::declaration::Function* decl) {
        if ( auto it = _foreign.find(decl); it != _foreign.end() )
            return it->second;

        auto feature = fmt("function '%s'", std::string(decl->id()));
        auto* fn = decl->function();
        auto cxx_name = fn->attributes()->find(hilti::attribute::kind::Cxxname)->valueAsString();
        if ( ! cxx_name )
            return _unsupported(feature, "a foreign function needs a constant &cxxname", decl->meta().location());

        std::vector<ir::ForeignParameter> parameters;
        for ( auto* param : fn->ftype()->parameters() ) {
            if ( param->default_() )
                return _unsupported(feature, "default parameter values are not supported", decl->meta().location());

            auto* type = param->type()->type();
            if ( type->isA<hilti::type::Any>() ) {
                if ( param->kind() == hilti::parameter::Kind::InOut )
                    return _unsupported(feature, "inout any parameters are not supported", param->meta().location());
                bool as_pointer = param->attributes()->find(hilti::attribute::kind::CxxAnyAsPtr) != nullptr;
                parameters.emplace_back(ir::TypeId(),
                                        as_pointer ? ir::ForeignArgument::AnyPointer : ir::ForeignArgument::TypeInfo);
                continue;
            }

            auto value_type = _valueType(type);
            if ( ! value_type || *value_type == _builder.voidType() )
                return _unsupported(feature, "parameter type is not supported yet", param->meta().location());

            parameters.emplace_back(param->kind() == hilti::parameter::Kind::InOut ? _builder.placeType(*value_type) :
                                                                                     *value_type);
        }

        auto result = _valueType(fn->ftype()->result()->type());
        if ( ! result )
            return _unsupported(feature, "result type is not supported yet", decl->meta().location());

        auto id = _builder.createForeignFunction(std::string(decl->id().local()),
                                                 *cxx_name,
                                                 std::move(parameters),
                                                 *result,
                                                 internSpan(_package, decl->meta().location()),
                                                 fn->attributes()->find(hilti::attribute::kind::HavePrototype));
        _foreign.emplace(decl, id);
        return id;
    }

    // The accessor for the scope that identifies the linked artifact to the runtime. The target supplies its
    // implementation, so it is reported as a binding.
    ir::ForeignFunctionId _linkedArtifactScope() {
        if ( ! _linked_artifact_scope.isSet() ) {
            _linked_artifact_scope =
                _builder.createTargetForeignFunction("linked_artifact_scope", {}, _builder.uint64Type());
            _bindings.push_back({.function = _linked_artifact_scope, .kind = TargetBindingKind::LinkedArtifactScope});
        }
        return _linked_artifact_scope;
    }

    // The runtime's formatting of a tuple of values into a format string.
    ir::ForeignFunctionId _formatter() {
        if ( ! _format.isSet() ) {
            std::vector<ir::ForeignParameter> parameters;
            parameters.emplace_back(_builder.stringType());
            parameters.emplace_back(ir::TypeId(), ir::ForeignArgument::AnyTuple);
            _format = _builder.createForeignFunction("formatTuple",
                                                     "hilti::rt::tuple::fmt",
                                                     std::move(parameters),
                                                     _builder.stringType(),
                                                     ir::SourceSpanId(),
                                                     true);
        }
        return _format;
    }

    // The runtime's `hilti::print` (one value) or `hilti::printTuple` (several values) with a newline.
    ir::ForeignFunctionId _printer(bool tuple) {
        auto& slot = tuple ? _print_tuple : _print;
        if ( ! slot.isSet() ) {
            std::vector<ir::ForeignParameter> parameters;
            parameters.emplace_back(ir::TypeId(),
                                    tuple ? ir::ForeignArgument::AnyTuple : ir::ForeignArgument::TypeInfo);
            parameters.emplace_back(_builder.boolType());
            slot = _builder.createForeignFunction(tuple ? "printTuple" : "print",
                                                  tuple ? "hilti::rt::tuple::print" : "hilti::rt::print",
                                                  std::move(parameters),
                                                  _builder.voidType(),
                                                  ir::SourceSpanId(),
                                                  true);
        }
        return slot;
    }

    std::optional<ir::Parameter> _parameter(hilti::declaration::Parameter* param,
                                            const std::string& feature,
                                            const hilti::Location& loc) {
        if ( param->default_() )
            return _unsupported(feature, "default parameter values are not supported", loc);

        if ( const auto* unit = _unitInfo(param->type()->type()) ) {
            if ( param->kind() == hilti::parameter::Kind::In || param->kind() == hilti::parameter::Kind::InOut )
                return ir::Parameter(_builder.unitType(unit->declaration),
                                     param->kind() == hilti::parameter::Kind::In ? ir::ParameterMode::Borrow :
                                                                                   ir::ParameterMode::BorrowMut);

            return _unsupported(feature, "unit parameters can only be borrowed", param->meta().location());
        }

        auto type = _valueType(param->type()->type());
        if ( ! type || *type == _builder.voidType() )
            return _unsupported(feature, "parameter type is not supported yet", param->meta().location());

        switch ( param->kind() ) {
            case hilti::parameter::Kind::Copy:
            case hilti::parameter::Kind::In:
                if ( typeDiscipline(_package, *type) == ir::ValueDiscipline::Affine )
                    return _unsupported(feature, "affine parameters are not supported yet", param->meta().location());

                return ir::Parameter(*type);
            case hilti::parameter::Kind::InOut:
                return ir::Parameter(_builder.placeType(*type), ir::ParameterMode::BorrowMut);
            case hilti::parameter::Kind::Unknown:
                return _unsupported(feature, "parameter kind is not known", param->meta().location());
        }

        hilti::util::cannotBeReached();
    }

    // Opaque types are nominal per native type: the same native name and constness is one declaration.
    ir::TypeId _opaque(const hilti::type::Library* library) {
        return _opaqueNative(library->cxxName(), library->isConstant());
    }

    ir::TypeId _opaqueNative(const std::string& cxx_name, bool constant) {
        auto key = fmt("%s %s", constant ? "const" : "mutable", cxx_name);
        if ( auto it = _opaque_types.find(key); it != _opaque_types.end() )
            return it->second;

        // HILTI copies library values by value, so only a constant native type is assumed copyable.
        ir::OpaqueTypeInfo info;
        info.cxx_name = cxx_name;
        info.constant = constant;
        info.lifecycle = ir::OpaqueLifecycle{.copyable = constant, .movable = true};
        auto decl = _builder.createOpaqueTypeDecl(cxx_name, std::move(info));
        auto type = _builder.opaqueType(decl);
        _opaque_types.emplace(std::move(key), type);
        return type;
    }

    std::unordered_map<const hilti::declaration::Function*, ir::FunctionId> _functions;
    std::unordered_map<const hilti::declaration::GlobalVariable*, ir::GlobalId> _globals;
    std::unordered_set<const hilti::declaration::GlobalVariable*> _initialized_globals;
    std::unordered_map<const hilti::declaration::Function*, ir::ForeignFunctionId> _foreign;
    std::unordered_map<std::string, ir::TypeId> _opaque_types;
    std::unordered_map<const type::Unit*, UnitInfo> _unit_info;
    ir::ForeignFunctionId _print;
    ir::ForeignFunctionId _print_tuple;
    ir::ForeignFunctionId _format;
    ir::ForeignFunctionId _linked_artifact_scope;
    std::vector<TargetBinding> _bindings;
    // Discovers the units reachable from `roots` and gives them, and their fields, identities. Procedures that take a
    // unit refer to those identities, so this runs before any procedure is lowered.
    bool _declare(const std::vector<hilti::declaration::Type*>& roots) {
        for ( auto* root : roots )
            _root_units.insert(root->type()->type()->as<type::Unit>());
        for ( auto* root : roots ) {
            if ( ! _discover(root) )
                return false;
        }

        for ( auto& spec : _units )
            spec.declaration = _builder.createUnitDecl(std::string(spec.source->id().local()),
                                                       internSpan(_package, spec.source->meta().location()));

        for ( auto& spec : _units ) {
            // Fields of the same name in different switch cases are one declaration, as the frontend has checked
            // that their types agree.
            std::unordered_map<std::string, ir::DeclId> fields;
            for ( auto& field : spec.fields ) {
                ir::TypeId field_type;
                switch ( field.form ) {
                    case FieldForm::Integer: field_type = _builder.integerType(field.width, field.signedness); break;
                    case FieldForm::Bytes: field_type = _builder.bytesType(); break;
                    case FieldForm::Vector:
                        field_type = _builder.vectorType(_builder.unitType(_spec(field.child).declaration));
                        break;
                    case FieldForm::Unit: field_type = _builder.unitType(_spec(field.child).declaration); break;
                    case FieldForm::Literal:
                    case FieldForm::RegExp: field_type = _builder.bytesType(); break;
                }
                field.type = field_type;
                if ( field.anonymous ) {
                    field.declaration = _builder.createFieldDecl(spec.declaration,
                                                                 "",
                                                                 field_type,
                                                                 internSpan(_package, field.source->meta().location()));
                    continue;
                }

                auto name = std::string(field.source->id().local());
                if ( auto it = fields.find(name); it != fields.end() ) {
                    if ( _package.declaration(it->second).type != field_type )
                        return _reject(spec.feature,
                                       "fields of the same name must have the same type",
                                       field.source->meta().location());
                    field.declaration = it->second;
                    continue;
                }

                field.declaration = _builder.createFieldDecl(spec.declaration,
                                                             name,
                                                             field_type,
                                                             internSpan(_package, field.source->meta().location()));
                fields.emplace(name, field.declaration);
            }

            _unit_info.emplace(spec.unit, UnitInfo{.declaration = spec.declaration, .fields = std::move(fields)});
        }

        return true;
    }

    // Lowers the parsers and the hooks of the declared units.
    bool _define(const std::vector<hilti::declaration::Type*>& roots) {
        for ( auto& spec : _units )
            spec.function = _builder.createParserFunction(spec.declaration,
                                                          internSpan(_package, spec.source->meta().location()),
                                                          spec.context.value_or(ir::TypeId{}));

        for ( auto& spec : _units ) {
            if ( ! _addHooks(spec) )
                return false;
        }

        for ( auto& spec : _units ) {
            if ( ! _emit(spec) )
                return false;
        }

        for ( auto* root : roots ) {
            const auto& spec = _spec(root->type()->type()->as<type::Unit>());
            std::optional<ir::ContextIdentity> context;
            if ( spec.context )
                context = ir::ContextIdentity{.name = spec.context_type_name, .elements = spec.context_names};
            _builder.addParserRoot(spec.declaration, spec.function, std::string(spec.unit->typeID().str()), context);
        }
        return true;
    }

    UnitSpec& _spec(type::Unit* unit) {
        for ( auto& spec : _units )
            if ( spec.unit == unit )
                return spec;
        hilti::util::cannotBeReached();
    }

    hilti::declaration::Type* _declaration(type::Unit* unit) const {
        for ( auto* decl : _discovery.unit_declarations )
            if ( decl->type()->type() == unit )
                return decl;
        return nullptr;
    }

    bool _discover(hilti::declaration::Type* decl) {
        auto* unit = decl->type()->type()->as<type::Unit>();
        auto feature = fmt("parser unit '%s'", std::string(decl->id()));
        if ( _visiting.contains(unit) )
            return _reject(feature, "recursive unit dependency", decl->meta().location());
        if ( _seen.contains(unit) )
            return true;
        _visiting.insert(unit);

        if ( unit->mayHaveFilter() )
            return _reject(feature,
                           "units that may have a filter attached are not supported yet",
                           decl->meta().location());
        // Ports, MIME types, and descriptions go into the parser's registration record, which PIR does not build yet.
        for ( const auto* property : {"%port", "%mime-type", "%description"} ) {
            if ( ! unit->propertyItems(property).empty() )
                return _reject(feature,
                               fmt("unit property '%s' is not supported yet", property),
                               decl->meta().location());
        }
        if ( ! unit->parameters().empty() || (unit->attributes() && *unit->attributes()) )
            return _reject(feature, "unit parameters and attributes are not supported", decl->meta().location());

        UnitSpec spec{.source = decl, .unit = unit, .feature = feature};
        if ( auto* context = unit->contextType() ) {
            // The runtime shares one context instance among the parsers of a connection, which only a root can receive.
            if ( ! _root_units.contains(unit) )
                return _reject(feature, "only a public unit can have a context", decl->meta().location());

            const auto* tuple = context->tryAs<hilti::type::Tuple>();
            if ( const auto* named = context->tryAs<hilti::type::Name>(); named && named->resolvedType() )
                tuple = named->resolvedType()->tryAs<hilti::type::Tuple>();
            if ( ! tuple || tuple->elements().empty() )
                return _reject(feature, "only a tuple of named integers can be a context", decl->meta().location());

            for ( const auto* element : tuple->elements() ) {
                auto element_type = _valueType(element->type()->type());
                if ( ! element->id() || ! element_type || _package.type(*element_type).kind != ir::TypeKind::Integer )
                    return _reject(feature, "only a tuple of named integers can be a context", decl->meta().location());
                spec.context_names.emplace_back(element->id());
            }

            spec.context_type_name = std::string(tuple->typeID());
            auto type = _valueType(tuple);
            if ( ! type )
                return _reject(feature, "unsupported context type", decl->meta().location());
            spec.context = *type;
        }
        std::vector<type::unit::Item*> items;
        for ( auto* item : unit->items() ) {
            if ( auto* unit_hook = item->tryAs<type::unit::item::UnitHook>() ) {
                spec.source_hooks.emplace_back(std::string(unit_hook->id().local()), unit_hook->hook());
                continue;
            }

            // The context declaration is already known from the unit's type.
            if ( auto* property = item->tryAs<type::unit::item::Property>();
                 property && property->id() == hilti::ID("%context") )
                continue;

            items.push_back(item);
        }

        auto discovered = _discoverItems(spec, items);
        if ( ! discovered )
            return false;
        spec.items = std::move(*discovered);

        _visiting.erase(unit);
        _seen.insert(unit);
        _units.push_back(std::move(spec));
        return true;
    }

    // Discovers the fields and switches of a unit, or of a switch case, in order.
    std::optional<std::vector<ItemSpec>> _discoverItems(UnitSpec& spec,
                                                        const std::vector<type::unit::Item*>& items,
                                                        bool in_case = false) {
        std::vector<ItemSpec> out;
        for ( auto* item : items ) {
            if ( auto* field = item->tryAs<type::unit::item::Field>() ) {
                if ( ! _discoverField(spec, field) )
                    return std::nullopt;
                out.push_back(ItemSpec{.field = spec.fields.size() - 1});
                continue;
            }

            auto* switch_ = item->tryAs<type::unit::item::Switch>();
            if ( ! switch_ )
                return _unsupported(spec.feature,
                                    "only plain fields and switches are supported",
                                    item->meta().location());

            auto loc = switch_->meta().location();
            if ( in_case )
                return _unsupported(spec.feature, "nested switches are not supported yet", loc);
            if ( switch_->condition() || (switch_->attributes() && *switch_->attributes()) ||
                 ! switch_->hooks().empty() )
                return _unsupported(spec.feature,
                                    "switch conditions, attributes, and hooks are not supported yet",
                                    loc);

            SwitchSpec sw{.source = switch_, .control = switch_->expression()};
            std::vector<std::vector<uint64_t>> tokens;
            if ( ! sw.control ) {
                auto found = _lookAheadSwitch(spec.unit, sw, spec.feature);
                if ( ! found )
                    return std::nullopt;
                tokens = std::move(*found);
            }
            for ( auto* c : switch_->cases() ) {
                auto* block = c->block();
                if ( block->condition() || (block->attributes() && *block->attributes()) ||
                     ! block->elseItems().empty() )
                    return _unsupported(spec.feature,
                                        "switch case blocks with conditions or attributes are not supported",
                                        c->meta().location());

                std::vector<type::unit::Item*> case_items;
                for ( auto* case_item : block->items() )
                    case_items.push_back(case_item);
                auto discovered = _discoverItems(spec, case_items, true);
                if ( ! discovered )
                    return std::nullopt;

                CaseSpec case_{.is_default = c->isDefault(),
                               .items = std::move(*discovered),
                               .location = c->meta().location()};
                for ( auto* value : c->expressions() )
                    case_.values.push_back(value);
                if ( ! sw.control )
                    case_.tokens = std::move(tokens[sw.cases.size()]);
                sw.cases.push_back(std::move(case_));
            }

            spec.switches.push_back(std::move(sw));
            out.push_back(ItemSpec{.switch_ = spec.switches.size() - 1});
        }

        return out;
    }

    // Discovers one field, which it appends to the unit's fields.
    bool _discoverField(UnitSpec& spec, type::unit::item::Field* field) {
        auto* unit = spec.unit;

        auto field_loc = field->meta().location();
        // A bytes literal may stay anonymous, since nothing refers to it.
        auto* ctor = _uncoerceCtor(field->ctor());
        auto* literal = ctor ? ctor->tryAs<hilti::ctor::Bytes>() : nullptr;
        auto* regexp = ctor ? ctor->tryAs<hilti::ctor::RegExp>() : nullptr;
        if ( (field->isAnonymous() && ! literal && ! regexp) || field->isSkip() || field->isForwarding() ||
             field->condition() || (field->isTransient() && ! field->isAnonymous()) ||
             (ctor && ! literal && ! regexp) || ! field->arguments().empty() || ! field->sinks().empty() )
            return _reject(spec.feature,
                           "field modifiers and constructors other than bytes and regexp literals are not supported",
                           field_loc);

        if ( regexp ) {
            auto* attrs = field->attributes();
            auto* item_type = field->itemType() ? field->itemType()->type() : nullptr;
            auto* parse_type = field->parseType() ? field->parseType()->type() : nullptr;
            // Only `&nosub` is understood, and a conversion changes the type that hooks see.
            if ( (attrs && attrs->attributes().size() > (attrs->find(attribute::kind::Nosub) ? 1U : 0U)) ||
                 field->repeatCount() || field->isContainer() || field->item() ||
                 ! field->originalType()->type()->isA<hilti::type::RegExp>() ||
                 ! (parse_type && parse_type->isA<hilti::type::Bytes>()) ||
                 ! (item_type && item_type->isA<hilti::type::Bytes>()) )
                return _reject(spec.feature,
                               "regexp fields with attributes or conversions are not supported yet",
                               field_loc);
            // As in legacy, captures are enabled unless a `&nosub` says that none are needed. Hooks that use them are
            // rejected when they are lowered.
            FieldSpec f{.source = field,
                        .form = FieldForm::RegExp,
                        .type_location = ctor->meta().location(),
                        .anonymous = field->isAnonymous(),
                        .no_sub = regexp->isNoSub() || (attrs && attrs->find(attribute::kind::Nosub))};
            for ( const auto& pattern : regexp->patterns() )
                f.patterns.push_back(ir::RegExpPattern{.value = pattern.value(),
                                                       .case_insensitive = pattern.isCaseInsensitive(),
                                                       .id = pattern.matchID()});
            for ( auto* hook : field->hooks() )
                f.source_hooks.push_back(hook);
            spec.fields.push_back(f);
            return true;
        }

        if ( literal ) {
            if ( (field->attributes() && *field->attributes()) || field->repeatCount() )
                return _reject(spec.feature, "bytes literals with attributes are not supported yet", field_loc);
            // Legacy reports a literal's failures at the literal itself.
            FieldSpec f{.source = field,
                        .form = FieldForm::Literal,
                        .type_location = ctor->meta().location(),
                        .literal = literal->value(),
                        .anonymous = field->isAnonymous()};
            for ( auto* hook : field->hooks() )
                f.source_hooks.push_back(hook);
            spec.fields.push_back(f);
            return true;
        }

        FieldSpec f{.source = field};
        for ( auto* hook : field->hooks() )
            f.source_hooks.push_back(hook);
        auto* parse_type = field->parseType() ? field->parseType()->type() : nullptr;
        auto* item_type = field->itemType() ? field->itemType()->type() : nullptr;
        auto* attrs = field->attributes();
        auto* size = attrs ? attrs->find(attribute::kind::Size) : nullptr;
        if ( auto integer = parse_type ? integerType(parse_type) : std::nullopt ) {
            if ( attrs && *attrs )
                return _reject(spec.feature, "field attributes are not supported yet", field_loc);
            auto item_integer = item_type ? integerType(item_type) : std::nullopt;
            if ( item_integer != integer || ! ir::isIntegerWidth(integer->width) || size || field->repeatCount() ||
                 field->item() )
                return _reject(spec.feature, "unsupported integer field form", field_loc);
            f.form = FieldForm::Integer;
            f.type_location = field->parseType()->meta().location();
            f.width = integer->width;
            f.signedness = integer->signedness;
        }
        else if ( parse_type && parse_type->isA<hilti::type::Bytes>() ) {
            auto length = size ? size->valueAsExpression() : nullptr;
            if ( ! length || field->repeatCount() || ! item_type || ! item_type->isA<hilti::type::Bytes>() ||
                 ! _onlySize(attrs) || field->item() )
                return _reject(spec.feature, "bytes require a &size and no other attributes", field_loc);
            f.form = FieldForm::Bytes;
            f.size = *length;
        }
        else if ( auto* vector = parse_type ? parse_type->tryAs<hilti::type::Vector>() : nullptr ) {
            auto* item_vector = item_type ? item_type->tryAs<hilti::type::Vector>() : nullptr;
            // A vector with a &size needs the byte bound of a root. Without one, look-ahead ends the loop.
            bool plain = size ? _onlySize(attrs) && _root_units.contains(unit) : ! (attrs && *attrs);
            if ( ! item_vector || ! plain || ! field->isContainer() || ! field->repeatCount() ||
                 ! field->repeatCount()->isA<hilti::expression::Ctor>() ||
                 ! field->repeatCount()->as<hilti::expression::Ctor>()->ctor()->isA<hilti::ctor::Null>() )
                return _reject(spec.feature, "unsupported vector field form", field_loc);
            f.child = _unitOf(vector->elementType()->type());
            if ( ! f.child )
                return _reject(spec.feature, "only vectors of units are supported", field_loc);
            if ( _root_units.contains(f.child) )
                return _reject(spec.feature, "vector child must be a private unit", field_loc);
            if ( size ) {
                auto expr = size->valueAsExpression();
                if ( ! expr )
                    return _reject(spec.feature, "vector &size must be an expression", field_loc);
                f.size = *expr;
                f.size_location = size->meta().location();
            }
            auto* child_decl = _declaration(f.child);
            if ( ! child_decl )
                return _reject(spec.feature, "vector child unit has no source declaration", field_loc);
            if ( ! _discover(child_decl) )
                return false;
            if ( ! size ) {
                auto look_ahead = _lookAhead(unit, field, spec.feature);
                if ( ! look_ahead )
                    return false;
                f.look_ahead = std::move(*look_ahead);
            }
            f.form = FieldForm::Vector;
        }
        else if ( auto* child = parse_type ? _unitOf(parse_type) : nullptr ) {
            if ( (attrs && *attrs) || field->repeatCount() || field->item() )
                return _reject(spec.feature, "sub-unit fields with attributes are not supported yet", field_loc);
            if ( _root_units.contains(child) )
                return _reject(spec.feature, "sub-unit must be a private unit", field_loc);
            auto* child_decl = _declaration(child);
            if ( ! child_decl )
                return _reject(spec.feature, "sub-unit has no source declaration", field_loc);
            if ( ! _discover(child_decl) )
                return false;
            f.form = FieldForm::Unit;
            f.child = child;
        }
        else
            return _reject(spec.feature, "unsupported field type", field_loc);
        spec.fields.push_back(f);
        return true;
    }

    std::optional<int64_t> _hookPriority(spicy::declaration::Hook* decl, const std::string& feature) {
        auto loc = decl->meta().location();
        if ( decl->hookType() != spicy::declaration::hook::Type::Standard || decl->isDebug() ||
             ! decl->ftype()->parameters().empty() || ! decl->ftype()->result()->type()->isA<hilti::type::Void>() )
            return _unsupported(feature, "only standard hooks without parameters are supported yet", loc);

        if ( ! decl->priority() )
            return 0;

        auto* value = _literalCtor(_uncoerce(decl->priority()));
        if ( auto* literal = value ? value->tryAs<hilti::ctor::SignedInteger>() : nullptr )
            return literal->value();

        if ( auto* literal = value ? value->tryAs<hilti::ctor::UnsignedInteger>() : nullptr )
            return static_cast<int64_t>(literal->value());

        return _unsupported(feature, "hook priorities must be integer literals", loc);
    }

    using PendingHooks = std::vector<std::pair<int64_t, spicy::declaration::Hook*>>;

    // A unit's hooks by where they run, before sorting by priority.
    struct UnitHooks {
        PendingHooks init;
        PendingHooks done;
        std::vector<PendingHooks> fields;
    };

    static std::string _hookFeature(const UnitSpec& spec) { return fmt("hook of %s", spec.feature); }

    bool _addHook(PendingHooks& pending, spicy::declaration::Hook* decl, const std::string& feature) {
        auto priority = _hookPriority(decl, feature);
        if ( ! priority )
            return false;

        pending.emplace_back(*priority, decl);
        return true;
    }

    // A field name may name several fields in different switch cases.
    bool _addNamedHook(const UnitSpec& spec,
                       UnitHooks& hooks,
                       const std::string& target,
                       spicy::declaration::Hook* decl,
                       const std::string& feature) {
        if ( target == "0x25_init" )
            return _addHook(hooks.init, decl, feature);

        if ( target == "0x25_done" )
            return _addHook(hooks.done, decl, feature);

        bool found = false;
        for ( size_t i = 0; i < spec.fields.size(); ++i ) {
            const auto& field = spec.fields[i];
            if ( field.anonymous || target != std::string(field.source->id().local()) )
                continue;

            found = true;
            if ( ! _addHook(hooks.fields[i], decl, feature) )
                return false;
        }

        return found || _reject(feature, fmt("hooks on '%s' are not supported yet", target), decl->meta().location());
    }

    bool _addHooks(UnitSpec& spec) {
        const auto feature = _hookFeature(spec);
        UnitHooks hooks{.fields = std::vector<PendingHooks>(spec.fields.size())};
        for ( const auto& [target, decl] : spec.source_hooks ) {
            if ( ! _addNamedHook(spec, hooks, target, decl, feature) )
                return false;
        }

        for ( size_t i = 0; i < spec.fields.size(); ++i ) {
            for ( auto* decl : spec.fields[i].source_hooks ) {
                if ( ! _addHook(hooks.fields[i], decl, feature) )
                    return false;
            }
        }

        for ( const auto* hook : _discovery.unit_hooks ) {
            if ( hook->hook()->unitTypeIndex() != spec.unit->typeIndex() )
                continue;

            if ( ! _addNamedHook(spec, hooks, std::string(hook->hook()->id().local()), hook->hook(), feature) )
                return false;
        }

        if ( ! _lowerHooks(spec, hooks.init, spec.init_hooks, false, nullptr) )
            return false;

        for ( size_t i = 0; i < spec.fields.size(); ++i ) {
            if ( ! _lowerHooks(spec, hooks.fields[i], spec.fields[i].hooks, false, &spec.fields[i]) )
                return false;
        }

        return _lowerHooks(spec, hooks.done, spec.hooks, true, nullptr);
    }

    bool _lowerHooks(const UnitSpec& spec,
                     PendingHooks& pending,
                     std::vector<ir::FunctionId>& ids,
                     bool complete,
                     const FieldSpec* field) {
        std::ranges::stable_sort(pending, [](const auto& a, const auto& b) { return a.first > b.first; });
        for ( const auto& [_, decl] : pending ) {
            auto id = _hook(spec, decl, complete, field);
            if ( ! id )
                return false;

            ids.push_back(*id);
        }

        return true;
    }

    // Lowers a hook with a writable borrow of `self`. All fields are addressable; the field-read analysis decides which
    // reads are valid. `complete` means the unit has been parsed. Integer and bytes hooks also receive the parsed value
    // as `$$`.
    std::optional<ir::FunctionId> _hook(const UnitSpec& spec,
                                        spicy::declaration::Hook* hook,
                                        bool complete,
                                        const FieldSpec* field) {
        auto feature = _hookFeature(spec);
        auto span = internSpan(_package, hook->meta().location());
        auto unit = _builder.unitType(spec.declaration);
        std::vector<ir::Parameter> params = {ir::Parameter(unit, ir::ParameterMode::BorrowMut)};
        bool has_value = field && _hookTakesValue(*field);
        if ( has_value )
            params.emplace_back(field->type, ir::ParameterMode::Take);
        if ( spec.context )
            params.emplace_back(_builder.placeType(*spec.context), ir::ParameterMode::BorrowMut);

        auto id = _builder.createFunction(fmt("%s_hook", std::string(spec.source->id().local())),
                                          std::move(params),
                                          _builder.voidType(),
                                          span);

        auto region = _package.function(id).root_region;
        auto block = _builder.createBlock(region);
        auto self = _builder.addArgument(id, block, 0, span);
        auto previous = std::exchange(_body,
                                      Body{.region = region,
                                           .block = block,
                                           .feature = feature,
                                           .self = self,
                                           .self_complete = complete});
        auto restore = hilti::util::scope_exit([&] { _body = std::move(previous); });
        if ( has_value && hook->dd() )
            _bind(hook->dd(), Variable{.value = _builder.addArgument(id, block, 1, span)});

        if ( spec.context )
            _body.context = _builder.addArgument(id, block, has_value ? 2 : 1, span);
        _body.context_names = &spec.context_names;

        // A hook sees the captures of its regexp field through `$@`, which PIR does not carry yet.
        if ( field && field->form == FieldForm::RegExp && ! field->no_sub ) {
            auto visitor = hilti::visitor::PreOrder();
            for ( auto* node : hilti::visitor::range(visitor, hook->body(), {}) )
                if ( auto* keyword = node->tryAs<hilti::expression::Keyword>();
                     keyword && keyword->kind() == hilti::expression::keyword::Kind::Captures )
                    return _unsupported(feature, "regexp captures are not supported yet", hook->meta().location());
        }

        if ( ! _lowerStatements(hook->body()->statements()) )
            return std::nullopt;

        _returnVoidIfOpen(span);
        return id;
    }

    // The literals that the grammar's look-ahead production of a loop decides on. The grammar is the legacy one, so
    // that the same loops are accepted. It was built before lowering, and its errors have been reported already.
    std::optional<LookAheadSpec> _lookAhead(type::Unit* unit,
                                            type::unit::item::Field* field,
                                            const std::string& feature) {
        auto loc = field->meta().location();
        for ( const auto& [_, production] : unit->grammar().productions() ) {
            const auto* loop = production->tryAs<codegen::production::While>();
            if ( ! loop || loop->meta().field() != field )
                continue;

            const auto& [exit_tokens, body_tokens] = loop->lookAheadProduction()->lookAheads();

            LookAheadSpec spec;
            if ( ! _internLookAhead(exit_tokens, spec.literals, spec.exit, feature, loc) ||
                 ! _internLookAhead(body_tokens, spec.literals, spec.body, feature, loc) )
                return std::nullopt;

            // As legacy does: an epsilon alternative without tokens takes the end of input.
            spec.eod_exits = exit_tokens.empty();
            return spec;
        }

        return _unsupported(feature, "the look-ahead of the loop is not in the grammar", loc);
    }

    // The literals that tell the cases of a switch by look-ahead apart, as the grammar decides them, and the one-based
    // literals that select each case. The grammar chains one look-ahead production per case after the first, the last
    // one outermost and located at the last case. Its second alternative is the last case, and its first one holds
    // all the cases before it.
    //
    // Legacy only sends a missing token to a default case that comes last, so no other default is supported.
    std::optional<std::vector<std::vector<uint64_t>>> _lookAheadSwitch(type::Unit* unit,
                                                                       SwitchSpec& sw,
                                                                       const std::string& feature) {
        auto cases = sw.source->cases();
        auto loc = sw.source->meta().location();
        if ( cases.size() < 2 )
            return _unsupported(feature, "a look-ahead switch needs at least two cases", loc);
        for ( size_t i = 0; i + 1 < cases.size(); ++i )
            if ( cases[i]->isDefault() )
                return _unsupported(feature, "only the last case of a look-ahead switch can be the default", loc);

        const codegen::production::LookAhead* level = nullptr;
        for ( const auto& [_, production] : unit->grammar().productions() ) {
            auto* candidate = production->tryAs<codegen::production::LookAhead>();
            if ( candidate && candidate->location() == cases.back()->meta().location() )
                level = candidate;
        }

        std::vector<codegen::production::Set> sets(cases.size());
        for ( size_t i = cases.size() - 1; i >= 1; --i ) {
            if ( ! level )
                return _unsupported(feature, "the look-ahead of the switch is not in the grammar", loc);

            sets[i] = level->lookAheads().second;
            if ( i == 1 )
                sets[0] = level->lookAheads().first;
            else
                level = level->alternatives().first->tryAs<codegen::production::LookAhead>();
        }

        std::vector<std::vector<uint64_t>> tokens(cases.size());
        for ( size_t i = 0; i < cases.size(); ++i ) {
            if ( ! _internLookAhead(sets[i], sw.literals, tokens[i], feature, loc, cases[i]->isDefault()) )
                return std::nullopt;

            if ( tokens[i].empty() && ! cases[i]->isDefault() )
                return _unsupported(feature, "only bytes literal look-ahead tokens are supported yet", loc);
        }

        // A default case that only parses a non-literal still needs a literal to look for.
        if ( sw.literals.empty() )
            return _unsupported(feature, "a look-ahead switch needs a bytes literal token", loc);
        return tokens;
    }

    // The unit that `type` is, directly or by name.
    bool _internLookAhead(const codegen::production::Set& tokens,
                          std::vector<std::string>& literals,
                          std::vector<uint64_t>& indices,
                          const std::string& feature,
                          const hilti::Location& loc,
                          bool is_default = false) {
        for ( const auto* token : tokens ) {
            const auto* production = token->tryAs<codegen::production::Ctor>();
            if ( ! production && is_default )
                continue;

            auto* ctor = _uncoerceCtor(production ? production->ctor() : nullptr);
            auto* bytes = ctor ? ctor->tryAs<hilti::ctor::Bytes>() : nullptr;
            if ( ! bytes )
                return _reject(feature, "only bytes literal look-ahead tokens are supported yet", loc);

            auto it = std::ranges::find(literals, bytes->value());
            if ( it == literals.end() )
                it = literals.insert(it, bytes->value());

            auto index = static_cast<uint64_t>(it - literals.begin()) + 1;
            if ( std::ranges::find(indices, index) != indices.end() )
                return _reject(feature,
                               "a look-ahead literal that repeats within an alternative is not supported",
                               loc);

            indices.push_back(index);
        }

        return true;
    }

    static type::Unit* _unitOf(hilti::UnqualifiedType* type) {
        if ( auto* named = type->tryAs<hilti::type::Name>() )
            return named->resolvedType() ? named->resolvedType()->tryAs<type::Unit>() : nullptr;
        return type->tryAs<type::Unit>();
    }

    static bool _onlySize(const hilti::AttributeSet* attrs) {
        return attrs && attrs->attributes().size() == 1 && attrs->find(attribute::kind::Size);
    }

    // Where emission continues: the current block, and the parser state and unit version that it holds.
    struct EmitPoint {
        ir::BlockId block;
        ir::InstId state;
        ir::InstId unit;
    };

    bool _emit(UnitSpec& spec) {
        _current_unit = &spec;
        _emit_context.reset();
        auto unit_span = internSpan(_package, spec.source->meta().location());
        auto block = _builder.createBlock(_package.function(_current_unit->function).root_region);
        auto state = _builder.addArgument(spec.function, block, 0, unit_span);
        if ( spec.context )
            _emit_context = _builder.addArgument(spec.function, block, 1, unit_span);
        auto unit_value = _builder.addUnitCreate(block, spec.declaration, unit_span);
        _at = EmitPoint{.block = block, .state = state, .unit = unit_value};
        _emitHooks(spec.init_hooks, unit_span);
        if ( ! _emitItems(spec.items) )
            return false;

        _emitHooks(spec.hooks, unit_span);
        _builder.addParserFinish(_at.block, _at.state, _at.unit, unit_span);
        return true;
    }

    bool _emitItems(const std::vector<ItemSpec>& items) {
        for ( const auto& item : items ) {
            auto ok = item.field ? _emitField(_current_unit->fields[*item.field]) :
                                   _emitSwitch(_current_unit->switches[*item.switch_]);
            if ( ! ok )
                return false;
        }
        return true;
    }

    // Lowers an expression of the unit, such as a `&size`, in the current block. An expression never adds blocks.
    std::optional<ir::InstId> _lowerUnitExpression(hilti::Expression* expr) {
        auto previous = std::exchange(_body,
                                      Body{.block = _at.block,
                                           .feature = _current_unit->feature,
                                           .self = _at.unit,
                                           .context = _emit_context,
                                           .context_names = &_current_unit->context_names});
        auto restore = hilti::util::scope_exit([&] { _body = std::move(previous); });
        return _lower(expr);
    }

    std::optional<ir::InstId> _lowerSize(const FieldSpec& field) {
        auto length = _lowerUnitExpression(field.size);
        if ( ! length )
            return std::nullopt;

        if ( _package.inst(*length).result_type != _builder.uint64Type() )
            return _unsupported(_current_unit->feature,
                                "&size must be an unsigned 64-bit integer",
                                field.source->meta().location());
        return length;
    }

    bool _emitField(const FieldSpec& field) {
        auto span = internSpan(_package, field.source->meta().location());
        ir::InstId value;
        switch ( field.form ) {
            case FieldForm::Integer:
            case FieldForm::Bytes: {
                ir::InstId read;
                if ( field.form == FieldForm::Integer )
                    read = _builder.addReadInteger(_at.block,
                                                   _at.state,
                                                   ir::ReadIntegerPayload{.width = field.width,
                                                                          .signedness = field.signedness,
                                                                          .byte_order = ir::ByteOrder::Network},
                                                   internSpan(_package, field.type_location));
                else {
                    auto length = _lowerSize(field);
                    if ( ! length )
                        return false;
                    read = _builder.addReadBytes(_at.block, _at.state, *length, span);
                }
                _at.state = _builder.addTupleGet(_at.block, read, 0, span);
                value = _builder.addTupleGet(_at.block, read, 1, span);
                break;
            }

            case FieldForm::Literal: {
                auto read = _builder.addExpectBytes(_at.block,
                                                    _at.state,
                                                    field.literal,
                                                    internSpan(_package, field.type_location));
                _at.state = _builder.addTupleGet(_at.block, read, 0, span);
                value = _builder.addTupleGet(_at.block, read, 1, span);
                break;
            }

            case FieldForm::RegExp: {
                auto regexp = _builder.internRegExp(field.patterns, field.no_sub, span);
                auto read =
                    _builder.addMatchRegExp(_at.block, _at.state, regexp, internSpan(_package, field.type_location));
                _at.state = _builder.addTupleGet(_at.block, read, 0, span);
                value = _builder.addTupleGet(_at.block, read, 1, span);
                break;
            }

            case FieldForm::Unit: {
                auto child = _builder.addParseSubunit(_at.block, _at.state, _spec(field.child).function, span);
                _at.state = _builder.addTupleGet(_at.block, child, 0, span);
                value = _builder.addTupleGet(_at.block, child, 1, span);
                break;
            }

            case FieldForm::Vector: {
                if ( field.look_ahead ) {
                    value = _emitLookAheadVector(field, span);
                    break;
                }

                auto length = _lowerSize(field);
                if ( ! length )
                    return false;

                _at.state = _builder.addEnterBound(_at.block, _at.state, *length, span);
                auto vector =
                    _builder.addVectorEmpty(_at.block, _builder.unitType(_spec(field.child).declaration), span);
                auto body = _builder.createRegion();
                auto body_block = _builder.createBlock(body);
                auto body_state = _builder.addRegionArgument(body_block, _at.state, span);
                auto body_vector = _builder.addRegionArgument(body_block, vector, span);
                auto child = _builder.addParseSubunit(body_block, body_state, _spec(field.child).function, span);
                auto next_state = _builder.addTupleGet(body_block, child, 0, span);
                auto element = _builder.addTupleGet(body_block, child, 1, span);
                auto next_vector = _builder.addVectorAppend(body_block, body_vector, element, span);
                _builder.addYield(body_block, {next_state, next_vector}, span);
                auto repeated = _builder.addRepeatToBound(_at.block, {_at.state, vector}, body, span);
                _at.state = _builder.addTupleGet(_at.block, repeated, 0, span);
                value = _builder.addTupleGet(_at.block, repeated, 1, span);
                _at.state = _builder.addLeaveBound(_at.block, _at.state, internSpan(_package, field.size_location));
                break;
            }
        }
        // Nothing later reads the input before the cursor: values are extracted and `self` holds the fields.
        _at.state = _builder.addReleaseInput(_at.block, _at.state, span);
        _at.unit = _builder.addPublishField(_at.block, _at.unit, value, field.declaration, span);
        _emitHooks(field.hooks, span, _hookTakesValue(field) ? std::optional(value) : std::nullopt);
        return true;
    }

    static bool _hookTakesValue(const FieldSpec& field) {
        return field.form == FieldForm::Integer || field.form == FieldForm::Bytes || field.form == FieldForm::Literal ||
               field.form == FieldForm::RegExp;
    }

    void _emitHooks(const std::vector<ir::FunctionId>& hooks,
                    ir::SourceSpanId span,
                    std::optional<ir::InstId> value = {}) {
        if ( hooks.empty() )
            return;

        std::vector<ir::InstId> args = {_at.unit};
        if ( value )
            args.push_back(*value);

        if ( _emit_context )
            args.push_back(*_emit_context);

        for ( auto hook : hooks )
            _builder.addCall(_at.block, hook, args, span);
    }

    // A loop of elements, each chosen by what the input starts with. The loop is a cycle of blocks, which carries the
    // parser state and the vector in Phis of its header. Emission continues in the exit, where the state and the
    // finished vector are the header's Phis.
    ir::InstId _emitLookAheadVector(const FieldSpec& field, ir::SourceSpanId span) {
        const auto& look_ahead = *field.look_ahead;
        auto region = _package.function(_current_unit->function).root_region;
        auto head = _builder.createBlock(region);
        auto body = _builder.createBlock(region);
        auto exit = _builder.createBlock(region);

        auto empty = _builder.addVectorEmpty(_at.block, _builder.unitType(_spec(field.child).declaration), span);
        auto state = _builder.addPhi(head, _builder.parserStateType(), span);
        auto vector = _builder.addPhi(head, _package.inst(empty).result_type, span);
        _builder.addUpsilon(_at.block, _at.state, state, span);
        _builder.addUpsilon(_at.block, empty, vector, span);
        _builder.addJump(_at.block, head, span);

        // A token that no alternative has ends the loop, and the next field reports the real error.
        auto peek = _builder.addPeekLiterals(head, state, look_ahead.literals, span);
        ir::SwitchPayload payload{.default_target = exit};
        for ( auto index : look_ahead.body )
            payload.cases.push_back({.value = ir::IntegerLiteral{index}, .target = body});
        for ( auto index : look_ahead.exit )
            payload.cases.push_back({.value = ir::IntegerLiteral{index}, .target = exit});

        auto end_of_input = exit;
        if ( ! look_ahead.eod_exits ) {
            end_of_input = _builder.createBlock(region);
            auto message =
                _builder.addStringConstant(end_of_input, "expected look-ahead token, but reached end-of-data", span);
            _builder.addFail(end_of_input, state, message, span);
        }
        payload.cases.push_back({.value = ir::IntegerLiteral{UINT64_MAX}, .target = end_of_input});
        _builder.addSwitch(head, peek, std::move(payload), span);

        auto before = _builder.addOffset(body, state, span);
        auto child = _builder.addParseSubunit(body, state, _spec(field.child).function, span);
        auto next_vector = _builder.addVectorAppend(body, vector, _builder.addTupleGet(body, child, 1, span), span);
        auto next_state = _builder.addRequireProgress(body, _builder.addTupleGet(body, child, 0, span), before, span);
        next_state = _builder.addReleaseInput(body, next_state, span);
        _builder.addUpsilon(body, next_state, state, span);
        _builder.addUpsilon(body, next_vector, vector, span);
        _builder.addJump(body, head, span);

        _at.block = exit;
        _at.state = state;
        return vector;
    }

    // A switch ends the current block with `core.switch` on its control value. Each case lowers its items in its own
    // block and then writes its parser state and unit into the Phis that begin the join block.
    bool _emitSwitch(const SwitchSpec& sw) {
        const auto& feature = _current_unit->feature;
        auto loc = sw.source->meta().location();
        auto span = internSpan(_package, loc);
        // By look-ahead, the control is which literal the input starts with, which only looks _at the input.
        ir::InstId value;
        if ( sw.control ) {
            auto control = _lowerUnitExpression(sw.control);
            if ( ! control )
                return false;
            value = *control;
        }
        else
            value = _builder.addPeekLiterals(_at.block, _at.state, sw.literals, span);

        auto type = _package.inst(value).result_type;
        if ( _package.type(type).kind != ir::TypeKind::Integer )
            return _reject(feature, "only integer switch controls are supported yet", loc);

        auto region = _package.function(_current_unit->function).root_region;
        std::vector<ir::BlockId> blocks;
        ir::SwitchPayload payload;
        for ( const auto& c : sw.cases ) {
            auto block = _builder.createBlock(region);
            blocks.push_back(block);
            if ( c.is_default )
                payload.default_target = block;
            for ( auto token : c.tokens )
                payload.cases.push_back(ir::SwitchCase{.value = ir::IntegerLiteral{token}, .target = block});
            for ( auto* expr : c.values ) {
                auto bits = _caseValue(expr, _package.type(type).integer);
                if ( ! bits )
                    return _reject(feature,
                                   "switch case values must be integer literals of the control's type",
                                   c.location);
                payload.cases.push_back(ir::SwitchCase{.value = ir::IntegerLiteral{*bits}, .target = block});
            }
        }
        // Without a default case, an unmatched value fails as legacy reports it.
        std::optional<ir::BlockId> unmatched;
        if ( ! payload.default_target.isSet() ) {
            unmatched = _builder.createBlock(region);
            payload.default_target = *unmatched;
        }
        // Legacy fails the same way _at the end of input as _at a token that no case has, _at the last case.
        if ( ! sw.control ) {
            auto fail_span = internSpan(_package, sw.cases.back().location);
            auto fail = [&](ir::BlockId block, const char* text) {
                _builder.addFail(block, _at.state, _builder.addStringConstant(block, text, fail_span), fail_span);
            };
            if ( unmatched )
                fail(*unmatched, "no expected look-ahead token found");
            auto end_of_input = _builder.createBlock(region);
            fail(end_of_input, "expected look-ahead token, but reached end-of-data");
            payload.cases.push_back(ir::SwitchCase{.value = ir::IntegerLiteral{UINT64_MAX}, .target = end_of_input});
            unmatched.reset();
        }
        _builder.addSwitch(_at.block, value, std::move(payload), span);
        if ( unmatched ) {
            auto format =
                _builder.addStringConstant(*unmatched, "no matching case in switch statement for value '%s'", span);
            auto message = _builder.addOpaqueOp(*unmatched,
                                                _formatter(),
                                                {format, _builder.addTuple(*unmatched, {value}, span)},
                                                span);
            _builder.addFail(*unmatched, _at.state, message, span);
        }

        auto join = _builder.createBlock(region);
        auto state_phi = _builder.addPhi(join, _package.inst(_at.state).result_type, span);
        auto unit_phi = _builder.addPhi(join, _package.inst(_at.unit).result_type, span);
        const auto start = _at;
        for ( size_t i = 0; i < sw.cases.size(); ++i ) {
            _at = EmitPoint{.block = blocks[i], .state = start.state, .unit = start.unit};
            if ( ! _emitItems(sw.cases[i].items) )
                return false;
            auto case_span = internSpan(_package, sw.cases[i].location);
            _builder.addUpsilon(_at.block, _at.state, state_phi, case_span);
            _builder.addUpsilon(_at.block, _at.unit, unit_phi, case_span);
            _builder.addJump(_at.block, join, case_span);
        }

        _at = EmitPoint{.block = join, .state = state_phi, .unit = unit_phi};
        return true;
    }

    static hilti::Expression* _uncoerce(hilti::Expression* expr) {
        while ( auto* coerced = expr->tryAs<hilti::expression::Coerced>() )
            expr = coerced->expression();

        return expr;
    }

    static hilti::Ctor* _uncoerceCtor(hilti::Ctor* ctor) {
        if ( auto* coerced = ctor ? ctor->tryAs<hilti::ctor::Coerced>() : nullptr )
            return coerced->coercedCtor();

        return ctor;
    }

    static hilti::Ctor* _literalCtor(hilti::Expression* expr) {
        auto* ctor = expr->tryAs<hilti::expression::Ctor>();
        return _uncoerceCtor(ctor ? ctor->ctor() : nullptr);
    }

    // The bits of a case value, an integer literal that fits `type`.
    static std::optional<uint64_t> _caseValue(hilti::Expression* expr, ir::IntegerType type) {
        auto* ctor = _literalCtor(_uncoerce(expr));
        if ( ! ctor )
            return std::nullopt;

        const auto max =
            ir::truncateBits(UINT64_MAX, type.signedness == ir::Signedness::Signed ? type.width - 1 : type.width);
        if ( auto* literal = ctor->tryAs<hilti::ctor::UnsignedInteger>() ) {
            if ( std::cmp_greater(literal->value(), max) )
                return std::nullopt;
            return literal->value();
        }
        if ( auto* literal = ctor->tryAs<hilti::ctor::SignedInteger>() ) {
            auto v = literal->value();
            if ( std::cmp_greater(v, max) ||
                 (type.signedness == ir::Signedness::Unsigned ? v < 0 : v < -static_cast<int64_t>(max) - 1) )
                return std::nullopt;
            return ir::truncateBits(static_cast<uint64_t>(v), type.width);
        }
        return std::nullopt;
    }

    const UnitSpec* _current_unit = nullptr;
    EmitPoint _at;
    std::optional<ir::InstId> _emit_context;
    std::vector<UnitSpec> _units;
    std::unordered_set<type::Unit*> _seen;
    std::unordered_set<type::Unit*> _visiting;
    std::unordered_set<type::Unit*> _root_units;
};

void Lowerer::Body::dump() const {
    std::cerr << fmt("%s, region %u, block %u%s\n", feature, region.index, block.index, open ? "" : " (closed)");
    if ( self )
        std::cerr << fmt("  self = %%%u\n", self->index);

    if ( context )
        std::cerr << fmt("  context = %%%u\n", context->index);

    for ( const auto& [decl, variable] : variables )
        std::cerr << fmt("  %s = %%%u%s%s\n",
                         decl->id().str(),
                         variable.value.index,
                         variable.is_place ? " (place)" : "",
                         moved.contains(decl) ? " (moved)" : "");
}

std::optional<Variable> Lowerer::_lookupGlobal(hilti::declaration::GlobalVariable* decl, const hilti::Location& loc) {
    auto id = _global(decl);
    if ( ! id )
        return std::nullopt;

    auto place = _builder.addGlobalPlace(_body.block, *id, internSpan(_package, loc));
    return Variable{.value = place, .is_place = true};
}

std::optional<UnitRef> Lowerer::_unit(hilti::Expression* expr) {
    expr = _uncoerce(expr);

    auto* name = expr->tryAs<hilti::expression::Name>();
    const auto* info = _unitInfo(expr->type()->type());
    if ( ! name || ! info )
        return _unsupported("a unit can only be used through self or a unit parameter", expr->meta().location());

    if ( name->id() == hilti::ID("self") ) {
        if ( ! _body.self )
            return _unsupported("self is not available here", expr->meta().location());
        return UnitRef{.value = *_body.self, .info = info, .is_self = true};
    }

    auto it = _body.variables.find(name->resolvedDeclaration());
    if ( it == _body.variables.end() || it->second.is_place ||
         ! _package.isValid(_package.inst(it->second.value).result_type) ||
         _package.type(_package.inst(it->second.value).result_type).kind != ir::TypeKind::Unit )
        return _unsupported(fmt("reference to '%s' is not supported", std::string(name->id())),
                            expr->meta().location());
    return UnitRef{.value = it->second.value, .info = info};
}

ir::InstId Lowerer::_lowerLinkedArtifactScope(const hilti::Location& loc) {
    return _builder.addOpaqueOp(_body.block, _linkedArtifactScope(), {}, internSpan(_package, loc));
}

std::optional<ir::InstId> Lowerer::_lowerForeignConstant(hilti::expression::Name* name) {
    auto loc = name->meta().location();
    // An enum label names its enum, so the label's type follows from that enum.
    auto type = _nativeEnum(name->id().namespace_());
    if ( ! type || _package.type(*type).kind != ir::TypeKind::Opaque )
        return _unsupported(fmt("reference to '%s' is not supported", std::string(name->id())), loc);
    return _builder.addForeignConstant(_body.block, *type, std::string(name->id()), internSpan(_package, loc));
}

std::optional<ir::InstId> Lowerer::_lowerCoerced(hilti::expression::Coerced* coerced) {
    auto loc = coerced->meta().location();
    auto operand = _lower(coerced->expression());
    if ( ! operand )
        return std::nullopt;

    auto value = *operand;
    auto from = _package.inst(value).result_type;
    auto to = _valueType(coerced->type()->type());
    if ( ! to )
        return _unsupported("unsupported coercion", loc);

    // Coercions that PIR's types do not distinguish, such as to a constant type, change nothing.
    if ( *to == from )
        return value;

    for ( auto rule : {ir::ConversionRule::IntegerWiden, ir::ConversionRule::IntegerToBool} ) {
        if ( ir::conversionAccepts(_package, rule, from, *to) )
            return _builder.addConvert(_body.block, value, *to, rule, internSpan(_package, loc));
    }

    return _unsupported("unsupported coercion", loc);
}

std::optional<ir::InstId> Lowerer::_lowerCtor(hilti::Ctor* ctor, const hilti::Location& loc) {
    ctor = _uncoerceCtor(ctor);

    // The frontend has already produced a literal of the target type, so a coerced literal needs no conversion.
    if ( auto* literal = ctor->tryAs<hilti::ctor::SignedInteger>() ) {
        if ( ! ir::isIntegerWidth(literal->width()) )
            return _unsupported("unsupported integer literal width", loc);
        return _builder.addIntConstant(_body.block,
                                       _builder.integerType(literal->width(), ir::Signedness::Signed),
                                       ir::truncateBits(static_cast<uint64_t>(literal->value()), literal->width()),
                                       internSpan(_package, loc));
    }

    if ( auto* literal = ctor->tryAs<hilti::ctor::UnsignedInteger>() ) {
        if ( ! ir::isIntegerWidth(literal->width()) )
            return _unsupported("unsupported integer literal width", loc);
        return _builder.addIntConstant(_body.block,
                                       _builder.integerType(literal->width(), ir::Signedness::Unsigned),
                                       ir::truncateBits(literal->value(), literal->width()),
                                       internSpan(_package, loc));
    }

    if ( auto* literal = ctor->tryAs<hilti::ctor::Port>() ) {
        auto type = _valueType(literal->type()->type());
        if ( ! type )
            return _unsupported("unsupported port type", loc);

        const auto& port = literal->value();
        auto transport = portTransport(port.protocol());
        if ( ! transport )
            return _unsupported("unsupported port protocol", loc);
        return _builder.addPortConstant(_body.block,
                                        *type,
                                        ir::PortLiteral{.number = port.port(), .transport = *transport},
                                        internSpan(_package, loc));
    }

    if ( auto* vector = ctor->tryAs<hilti::ctor::Vector>() ) {
        auto element = _valueType(vector->elementType()->type());
        if ( ! element )
            return _unsupported("unsupported vector element type", loc);

        auto span = internSpan(_package, loc);
        auto result = _builder.addVectorEmpty(_body.block, *element, span);
        for ( auto* value : vector->value() ) {
            auto appended = _lower(value);
            if ( ! appended )
                return std::nullopt;
            result = _builder.addVectorAppend(_body.block, result, *appended, span);
        }
        return result;
    }

    if ( auto* literal = ctor->tryAs<hilti::ctor::Bool>() )
        return _builder.addBoolConstant(_body.block, literal->value(), internSpan(_package, loc));

    if ( auto* literal = ctor->tryAs<hilti::ctor::String>() )
        return _builder.addStringConstant(_body.block, literal->value(), internSpan(_package, loc));

    if ( auto* literal = ctor->tryAs<hilti::ctor::Bytes>() )
        return _builder.addBytesConstant(_body.block, literal->value(), internSpan(_package, loc));

    if ( auto* tuple = ctor->tryAs<hilti::ctor::Tuple>() ) {
        std::vector<ir::InstId> elements;
        for ( auto* element : tuple->value() ) {
            auto value = _lower(element);
            if ( ! value )
                return std::nullopt;
            elements.push_back(*value);
        }
        return _builder.addTuple(_body.block, std::move(elements), internSpan(_package, loc));
    }

    return _unsupported("unsupported literal", loc);
}

bool Lowerer::_lowerIf(hilti::statement::If* stmt) {
    if ( stmt->init() )
        return _reject("if statements with an initializer are not supported", stmt->meta().location());

    auto cond = _lower(stmt->condition());
    if ( ! cond )
        return false;

    auto condition = *cond;
    if ( _package.inst(condition).result_type != _builder.boolType() )
        return _reject("if conditions must be bool", stmt->condition()->meta().location());

    auto span = internSpan(_package, stmt->meta().location());
    auto then_block = _builder.createBlock(_body.region);
    auto else_block = _builder.createBlock(_body.region);
    _builder.addBranch(_body.block, condition, then_block, else_block, span);

    if ( ! _lowerArm(stmt->true_(), then_block) )
        return false;

    auto fall_through_then = _body.open ? std::optional(_body.block) : std::nullopt;
    if ( ! _lowerArm(stmt->false_(), else_block) )
        return false;

    auto fall_through_else = _body.open ? std::optional(_body.block) : std::nullopt;
    if ( ! fall_through_then && ! fall_through_else ) {
        // Both arms return, so nothing after the statement is reachable.
        _body.open = false;
        return true;
    }

    auto join = _builder.createBlock(_body.region);
    if ( fall_through_then )
        _builder.addJump(*fall_through_then, join, span);
    if ( fall_through_else )
        _builder.addJump(*fall_through_else, join, span);

    _body.block = join;
    _body.open = true;
    return true;
}

bool Lowerer::_lowerStatement(hilti::Statement* stmt) {
    if ( auto* ret = stmt->tryAs<hilti::statement::Return>() ) {
        if ( ! ret->expression() ) {
            _builder.addReturnVoid(_body.block, internSpan(_package, ret->meta().location()));
            _body.open = false;
            return true;
        }

        auto value = _lower(ret->expression());
        if ( ! value )
            return false;

        _builder.addReturn(_body.block, *value, internSpan(_package, ret->meta().location()));
        _body.open = false;
        return true;
    }

    if ( auto* block = stmt->tryAs<hilti::statement::Block>() )
        return _lowerStatements(block->statements());

    if ( auto* if_stmt = stmt->tryAs<hilti::statement::If>() )
        return _lowerIf(if_stmt);

    if ( auto* decl = stmt->tryAs<hilti::statement::Declaration>() ) {
        auto* local = decl->declaration()->tryAs<hilti::declaration::LocalVariable>();
        if ( local && ! local->init() ) {
            // The only default values a local may have are an empty vector and an empty set.
            auto declared = _valueType(local->type()->type());
            if ( ! declared || (_package.type(*declared).kind != ir::TypeKind::Vector &&
                                _package.type(*declared).kind != ir::TypeKind::Set) )
                return _reject("only local vectors and sets may be declared without an initializer",
                               stmt->meta().location());

            auto span = internSpan(_package, stmt->meta().location());
            auto element = _package.type(*declared).type_arguments[0];
            auto empty = _package.type(*declared).kind == ir::TypeKind::Vector ?
                             _builder.addVectorEmpty(_body.block, element, span) :
                             _builder.addSetEmpty(_body.block, element, span);
            _bind(local, Variable{.value = _builder.addLocalPlace(_body.block, empty, span), .is_place = true});
            return true;
        }

        if ( ! local || ! local->init() )
            return _reject("only local variables with an initializer are supported", stmt->meta().location());

        auto init = _lower(local->init());
        if ( ! init )
            return false;

        auto value = *init;
        auto declared = _valueType(local->type()->type());
        if ( ! declared || *declared != _package.inst(value).result_type )
            return _reject("local variable initializer must have the declared type", stmt->meta().location());

        // A native value that cannot be copied is held as the value itself, so that a later read moves it. It cannot be
        // assigned, since an assignment needs a place, and PIR does not yet give such a place.
        if ( _isNonCopyableOpaque(*declared) ) {
            _bind(local, Variable{.value = value, .is_place = false});
            return true;
        }

        auto place = _builder.addLocalPlace(_body.block, value, internSpan(_package, stmt->meta().location()));
        _bind(local, Variable{.value = place, .is_place = true});
        return true;
    }

    if ( auto* print = stmt->tryAs<spicy::statement::Print>() ) {
        std::vector<ir::InstId> values;
        for ( auto* expr : print->expressions() ) {
            auto value = _lower(expr);
            if ( ! value )
                return false;
            values.push_back(*value);
        }

        // As the standard code generator does: no operand prints an empty line; several operands print as one tuple.
        auto span = internSpan(_package, stmt->meta().location());
        if ( values.empty() )
            values.push_back(_builder.addStringConstant(_body.block, "", span));

        auto newline = _builder.addBoolConstant(_body.block, true, span);
        if ( values.size() == 1 ) {
            _builder.addOpaqueOp(_body.block, _printer(false), {values[0], newline}, span);
            return true;
        }

        auto tuple = _builder.addTuple(_body.block, std::move(values), span);
        _builder.addOpaqueOp(_body.block, _printer(true), {tuple, newline}, span);
        return true;
    }

    // A location marker around an expression is the expression as a statement, with the location it carries.
    if ( auto* marked = stmt->tryAs<hilti::statement::SetLocation>() ) {
        auto value = _lower(marked->expression());
        if ( ! value )
            return false;
        return true;
    }

    if ( auto* expr_stmt = stmt->tryAs<hilti::statement::Expression>() ) {
        auto* expr = expr_stmt->expression();
        if ( auto* assign = expr->tryAs<hilti::expression::Assign>() ) {
            if ( auto* target_op = assign->target()->tryAs<hilti::expression::ResolvedOperator>();
                 target_op && target_op->kind() == hilti::operator_::Kind::Member ) {
                if ( auto* member = _contextMember(target_op) ) {
                    auto element = _contextElement(member, target_op->meta().location());
                    if ( ! element )
                        return false;

                    auto source = _lower(assign->source());
                    if ( ! source )
                        return false;

                    return _storeContextElement(*element, *source, stmt->meta().location());
                }
            }

            auto target = _place(assign->target());
            if ( ! target )
                return false;

            auto source = _lower(assign->source());
            if ( ! source )
                return false;

            _builder.addStore(_body.block, *target, *source, internSpan(_package, stmt->meta().location()));
            return true;
        }

        // A call's result is discarded; the call itself stays because its effects are observable.
        auto value = _lower(expr);
        if ( ! value )
            return false;
        return true;
    }

    // A comment has no effect on the parser.
    if ( stmt->isA<hilti::statement::Comment>() )
        return true;

    return _reject("only return, print, local declarations, assignments, and calls are supported",
                   stmt->meta().location());
}

std::optional<ir::InstId> Lowerer::_lowerFormat(hilti::expression::ResolvedOperator* op) {
    auto loc = op->meta().location();
    auto* ctor = op->op1()->tryAs<hilti::expression::Ctor>();
    auto* tuple = ctor ? ctor->ctor()->tryAs<hilti::ctor::Tuple>() : nullptr;
    if ( ! tuple )
        return _unsupported("only a tuple constructor can supply the values of a format string", loc);

    auto format = _lower(op->op0());
    if ( ! format )
        return std::nullopt;

    std::vector<ir::InstId> values;
    for ( auto* element : tuple->value() ) {
        auto value = _lower(element);
        if ( ! value )
            return std::nullopt;
        values.push_back(*value);
    }

    auto span = internSpan(_package, loc);
    auto arguments = _builder.addTuple(_body.block, std::move(values), span);
    return _builder.addOpaqueOp(_body.block, _formatter(), {*format, arguments}, span);
}

std::optional<ir::InstId> Lowerer::_lowerCall(hilti::expression::ResolvedOperator* op) {
    auto* name = op->op0()->tryAs<hilti::expression::Name>();
    auto* callee = name ? name->resolvedDeclaration()->tryAs<hilti::declaration::Function>() : nullptr;
    if ( ! callee )
        return _unsupported("only calls to functions are supported", op->meta().location());

    auto* ctor = op->op1()->tryAs<hilti::expression::Ctor>();
    auto* tuple = ctor ? ctor->ctor()->tryAs<hilti::ctor::Tuple>() : nullptr;
    if ( ! tuple )
        return _unsupported("call arguments must be a tuple", op->meta().location());

    const auto& args = tuple->value();
    const auto params = callee->function()->ftype()->parameters();
    if ( args.size() != params.size() )
        return _unsupported("calls must pass every parameter explicitly", op->meta().location());

    std::vector<ir::InstId> values;
    for ( size_t i = 0; i < args.size(); ++i ) {
        // A unit parameter borrows the caller's unit object.
        if ( _unitInfo(params[i]->type()->type()) ) {
            auto unit = _unit(args[i]);
            if ( ! unit )
                return std::nullopt;
            // A callee may read any field of the unit it borrows, so the unit must be complete. A unit that is still
            // being parsed has unpublished fields, which legacy execution would find unset.
            const auto& ref = *unit;
            if ( ref.is_self && ! _body.self_complete )
                return _unsupported("a unit that is not fully published cannot be passed to a function",
                                    args[i]->meta().location());
            values.push_back(ref.value);
            continue;
        }

        auto arg = params[i]->kind() == hilti::parameter::Kind::InOut ? _place(args[i]) : _lower(args[i]);
        if ( ! arg )
            return std::nullopt;
        values.push_back(*arg);
    }

    auto span = internSpan(_package, op->meta().location());
    if ( callee->function()->attributes()->find(hilti::attribute::kind::Cxxname) ) {
        auto target = _foreignFunction(callee);
        if ( ! target )
            return std::nullopt;
        return _builder.addOpaqueOp(_body.block, *target, std::move(values), span);
    }

    auto ordinary = _function(callee);
    if ( ! ordinary )
        return std::nullopt;
    return _builder.addCall(_body.block, *ordinary, std::move(values), span);
}

std::optional<UnsupportedFeature> Lowerer::run(std::vector<TargetBinding>& bindings) {
    // If discovery doesn't support something, lowering also won't.
    if ( _discovery.unrepresented_content )
        return _discovery.unrepresented_content;

    for ( const auto& include : _discovery.cxx_includes )
        _builder.addCxxInclude(include);

    // Identities first, in declaration order, so that the globals' order does not depend on which function refers to
    // them first.
    for ( auto* decl : _discovery.globals ) {
        if ( auto declared = _declareGlobal(decl); ! declared )
            return _failed();
    }

    // Units get their identities before any procedure is lowered, since a procedure may take a unit.
    std::vector<hilti::declaration::Type*> unit_roots;
    for ( auto* decl : _discovery.roots ) {
        if ( auto* type_decl = decl->tryAs<hilti::declaration::Type>() ) {
            if ( type_decl->type()->alias() )
                return unsupported(fmt("public unit alias '%s'", std::string(type_decl->id())),
                                   "public unit aliases are not supported yet",
                                   type_decl->meta().location());

            unit_roots.push_back(type_decl);
        }
    }

    if ( ! _declare(unit_roots) )
        return _failed();

    for ( auto* decl : _discovery.roots ) {
        if ( auto* fn_decl = decl->tryAs<hilti::declaration::Function>() ) {
            if ( fn_decl->function()->attributes()->find(hilti::attribute::kind::Cxxname) )
                return unsupported(fmt("public foreign function '%s'", std::string(fn_decl->id())),
                                   "public foreign functions are not supported yet",
                                   fn_decl->meta().location());

            // Discovery only reports public declarations, so each one is an exported function.
            auto lowered = _function(fn_decl);
            if ( ! lowered )
                return _failed();

            // A unit has no public form in a function's signature: the generated unit is not the legacy one.
            for ( auto* param : fn_decl->function()->ftype()->parameters() )
                if ( _unitInfo(param->type()->type()) )
                    return unsupported(fmt("public function '%s'", std::string(fn_decl->id())),
                                       "public functions cannot take a unit",
                                       fn_decl->meta().location());

            _builder.addFunctionRoot(*lowered);
        }
    }

    for ( auto* decl : _discovery.globals ) {
        if ( auto lowered = _global(decl); ! lowered )
            return _failed();
    }

    for ( const auto& [decl, phase] : _discovery.initializers ) {
        auto lowered = _function(decl);
        if ( ! lowered )
            return _failed();

        _builder.addInitializer(phase, *lowered);
    }

    if ( ! _define(unit_roots) )
        return _failed();

    bindings = std::move(_bindings);
    return std::nullopt;
}

} // namespace

RootDiscovery discoverRoots(const hilti::ASTContext& ctx) {
    auto v = VisitorRoots();
    visitor::visit(v, ctx.root(), ".spicy");
    return std::move(v.discovery);
}

std::optional<UnsupportedFeature> lowerRoots(const RootDiscovery& discovery,
                                             ir::Package& package,
                                             std::vector<TargetBinding>& bindings) {
    return Lowerer(discovery, package).run(bindings);
}

} // namespace spicy::detail::pir
