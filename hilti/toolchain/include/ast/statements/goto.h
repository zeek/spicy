// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <utility>

#include <hilti/ast/id.h>
#include <hilti/ast/statement.h>
#include <hilti/ast/statements/label.h>

namespace hilti::statement {

/**
 * AST node for a `goto` to a label in the same function.
 */
class Goto : public Statement {
public:
    /** Returns the ID of the label this `goto` jumps to. */
    const auto& target() const { return _target; }

    /** Returns the linked label, or null before the resolver has run. */
    Label* linkedLabel() const { return _label; }

    /** Links the label this `goto` jumps to; normally called only by the resolver. */
    void setLinkedLabel(Label* label) { _label = label; }

    node::Properties properties() const final {
        auto p = node::Properties{{"target", _target}};

        if ( _label )
            p.insert({"label", util::fmt("%p", _label->identity())});

        return Statement::properties() + std::move(p);
    }

    static auto create(ASTContext* ctx, ID target, Meta meta = {}) {
        return ctx->make<Goto>(ctx, {}, std::move(target), std::move(meta));
    }

protected:
    Goto(ASTContext* ctx, Nodes children, ID target, Meta meta)
        : Statement(ctx, NodeTags, std::move(children), std::move(meta)), _target(std::move(target)) {}

    HILTI_NODE_1(statement::Goto, Statement, final);

private:
    ID _target;
    Label* _label = nullptr;
};

} // namespace hilti::statement
