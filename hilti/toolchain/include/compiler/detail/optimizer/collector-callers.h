// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <hilti/compiler/detail/optimizer/pass.h>

namespace hilti::detail::optimizer {

/** Collects direct calls and references to functions or methods as values. */
struct CollectorCallers : public optimizer::visitor::Collector {
    using optimizer::visitor::Collector::Collector;

    // Maps the call operator to the places where's been used.
    using Callers = std::map<const Operator*, std::vector<expression::ResolvedOperator*>>;
    Callers callers;

    const Callers::mapped_type* uses(const Operator* x) const {
        if ( ! callers.contains(x) )
            return nullptr;

        return &callers.at(x);
    }

    bool usedAsValue(const ID& function_id) const { return _value_uses.contains(function_id); }

    void operator()(operator_::function::Call* n) final { callers[&n->operator_()].push_back(n); }

    void operator()(operator_::struct_::MemberCall* n) final { callers[&n->operator_()].push_back(n); }

    void operator()(expression::Name* n) final {
        if ( const auto* call = n->parent()->tryAs<operator_::function::Call>(); call && call->op0() == n )
            return;

        _recordValueUse(n->resolvedDeclaration());
    }

    void operator()(operator_::struct_::MemberConst* n) final { _recordMemberValueUse(n); }
    void operator()(operator_::struct_::MemberNonConst* n) final { _recordMemberValueUse(n); }
    void operator()(operator_::struct_::TryMember* n) final { _recordMemberValueUse(n); }

private:
    void _recordValueUse(const Declaration* decl) {
        const auto* field = decl->tryAs<declaration::Field>();
        if ( decl->isA<declaration::Function>() || (field && field->type()->type()->isA<type::Function>()) )
            _value_uses.insert(optimizer()->functionID(decl));
    }

    void _recordMemberValueUse(expression::ResolvedOperator* n) {
        if ( const auto* type = n->op0()->type()->innermostType()->type()->tryAs<type::Struct>() ) {
            if ( const auto* field = type->field(n->op1()->as<expression::Member>()->id()) )
                _recordValueUse(field);
        }
    }

    std::unordered_set<ID> _value_uses;
};

} // namespace hilti::detail::optimizer
