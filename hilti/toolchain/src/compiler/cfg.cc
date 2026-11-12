// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include "hilti/compiler/detail/cfg.h"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <optional>
#include <ranges>
#include <string>
#include <utility>
#include <vector>

#include <hilti/rt/util.h>

#include <hilti/ast/attribute.h>
#include <hilti/ast/ctors/tuple.h>
#include <hilti/ast/declaration.h>
#include <hilti/ast/declarations/constant.h>
#include <hilti/ast/declarations/expression.h>
#include <hilti/ast/declarations/field.h>
#include <hilti/ast/declarations/function.h>
#include <hilti/ast/declarations/global-variable.h>
#include <hilti/ast/declarations/local-variable.h>
#include <hilti/ast/declarations/module.h>
#include <hilti/ast/declarations/parameter.h>
#include <hilti/ast/declarations/type.h>
#include <hilti/ast/expression.h>
#include <hilti/ast/expressions/assign.h>
#include <hilti/ast/expressions/coerced.h>
#include <hilti/ast/expressions/ctor.h>
#include <hilti/ast/expressions/keyword.h>
#include <hilti/ast/expressions/logical-and.h>
#include <hilti/ast/expressions/logical-not.h>
#include <hilti/ast/expressions/logical-or.h>
#include <hilti/ast/expressions/member.h>
#include <hilti/ast/expressions/name.h>
#include <hilti/ast/expressions/resolved-operator.h>
#include <hilti/ast/expressions/ternary.h>
#include <hilti/ast/function.h>
#include <hilti/ast/location.h>
#include <hilti/ast/node.h>
#include <hilti/ast/operator.h>
#include <hilti/ast/operators/function.h>
#include <hilti/ast/operators/struct.h>
#include <hilti/ast/operators/union.h>
#include <hilti/ast/scope-lookup.h>
#include <hilti/ast/statement.h>
#include <hilti/ast/statements/assert.h>
#include <hilti/ast/statements/block.h>
#include <hilti/ast/statements/break.h>
#include <hilti/ast/statements/comment.h>
#include <hilti/ast/statements/continue.h>
#include <hilti/ast/statements/declaration.h>
#include <hilti/ast/statements/expression.h>
#include <hilti/ast/statements/for.h>
#include <hilti/ast/statements/goto.h>
#include <hilti/ast/statements/if.h>
#include <hilti/ast/statements/label.h>
#include <hilti/ast/statements/return.h>
#include <hilti/ast/statements/set_location.h>
#include <hilti/ast/statements/switch.h>
#include <hilti/ast/statements/throw.h>
#include <hilti/ast/statements/try.h>
#include <hilti/ast/statements/while.h>
#include <hilti/ast/statements/yield.h>
#include <hilti/ast/type.h>
#include <hilti/ast/types/bytes.h>
#include <hilti/ast/types/list.h>
#include <hilti/ast/types/map.h>
#include <hilti/ast/types/reference.h>
#include <hilti/ast/types/set.h>
#include <hilti/ast/types/stream.h>
#include <hilti/ast/types/struct.h>
#include <hilti/ast/types/vector.h>
#include <hilti/ast/visitor.h>
#include <hilti/base/timing.h>
#include <hilti/base/util.h>

using namespace hilti;
using namespace hilti::detail;
using namespace hilti::detail::cfg;

namespace {
// Helper to detect whether `operand` is used as a `const` argument to a given `operator_`.
bool isConstOperand(const expression::ResolvedOperator* operator_, const Expression* expr) {
    auto get_kind = [&]() -> std::optional<parameter::Kind> {
        auto kind_from_oplist = [&](Expression* operand, int i) -> std::optional<parameter::Kind> {
            if ( ! operand )
                return {};

            type::operand_list::Operand* op = nullptr;

            auto* d = operator_->operator_().signature().operands->operand(i);
            if ( ! d )
                return {};

            if ( operand == expr )
                op = d;

            else if ( auto* ctor = operand->tryAs<expression::Ctor>() )
                if ( auto* tuple = ctor->ctor()->tryAs<ctor::Tuple>() ) {
                    const auto& value = tuple->value();
                    if ( auto it = std::ranges::find(value, expr); it != value.end() ) {
                        if ( auto* operands = d->type()->type()->tryAs<type::OperandList>() )
                            op = operands->operand(static_cast<int>(std::distance(value.begin(), it)));
                    }
                }

            if ( op )
                return op->kind();

            return {};
        };

        for ( int i = 0; std::cmp_less(i, operator_->operands().size()); ++i ) {
            if ( auto* op = operator_->operands()[i] )
                if ( auto kind = kind_from_oplist(op, i) )
                    return kind;
        }

        return {};
    };

    if ( auto kind = get_kind() )
        switch ( *kind ) {
            case parameter::Kind::Copy: [[fallthrough]];
            case parameter::Kind::In: return true;
            case parameter::Kind::Unknown: [[fallthrough]];
            case parameter::Kind::InOut: return false;
        };

    return false;
}

bool unionAliases(std::set<Declaration*>& a, std::set<Declaration*>& b, Declaration* a_decl, Declaration* b_decl) {
    // Create a merged set first so they can be added in a single operation
    auto a_size = a.size();
    auto b_size = b.size();

    std::set<Declaration*> merged;
    merged.insert(a.begin(), a.end());
    merged.insert(b.begin(), b.end());

    // Insert all of the merged aliases, except remove their own decls. A decl does not alias itself.
    a.insert(merged.begin(), merged.end());
    a.erase(a_decl);
    b.insert(merged.begin(), merged.end());
    b.erase(b_decl);

    return a.size() != a_size || b.size() != b_size;
}

} // namespace

std::deque<GraphNode> CFG::postorder() const {
    std::deque<GraphNode> sorted;

    std::unordered_set<NodeId> visited;

    std::function<void(NodeId)> dfs_visit = [&](NodeId node_id) {
        if ( visited.contains(node_id) )
            return;

        visited.insert(node_id);

        for ( const auto& neighbor_id : _graph.neighborsDownstream(node_id) )
            dfs_visit(neighbor_id);

        const auto* node = _graph.getNode(node_id);
        assert(node);
        sorted.push_back(*node);
    };

    // This will sort all reachable nodes.
    dfs_visit(_begin->identity());

    return sorted;
}

bool cfg::contains(const Node& outer, const Node& inner) {
    const auto* n = &inner;

    do {
        if ( n == &outer )
            return true;
        n = n->parent();
    } while ( n );

    return false;
}

bool cfg::isInsideSubCFGNode(const Node* inner, const Node* root, const CFG::Graph& graph) {
    for ( const Node* n = inner; n && n != root; n = n->parent() ) {
        if ( graph.getNode(n->identity()) )
            return true;
    }

    return false;
}

CFG::CFG(ASTContext* context, const Node* root)
    : _context(context),
      _begin(_getOrAddNode(_createMetaNode<Start>())),
      _end(_getOrAddNode(_createMetaNode<End>(root))) {
    util::timing::Collector _1("hilti/compiler/cfg");

    assert(root && root->isA<statement::Block>() && "only building from blocks currently supported");

    _begin = _addGlobals(_begin, *root);
    _begin = _addParameters(_begin, *root);

    auto last = _addBlock(_begin, root->children(), root);
    if ( last != _end )
        _addEdge(last, _end);

    // Prune artifacts from CFG construction.
    //
    // Since we construct flows top-down we might have added flows with `Meta`
    // nodes with no incoming edges, in particular scope ends for blocks which
    // we never pass through due to earlier return. This is different from true
    // unreachable flows in the code, e.g., statements after `return` which
    // have non-`Meta` nodes. The only `Meta` node with no incoming edges
    // should be the `Start` node, so we remove all others.
    while ( true ) {
        std::set<uintptr_t> dead_ends;

        for ( const auto& [id, n] : _graph.nodes() ) {
            if ( n.neighbors_upstream.empty() && n.value->isA<MetaNode>() && ! n.value->isA<Start>() )
                dead_ends.insert(id);
        }

        for ( const auto& id : dead_ends )
            _graph.removeNode(id);

        if ( dead_ends.empty() )
            break;
    }

    _populateDataflow();
}

GraphNode CFG::_addGlobals(GraphNode predecessor, const Node& root) {
    auto* p = root.parent();
    if ( ! p )
        return predecessor;

    auto* mod = p->tryAs<declaration::Module>();
    if ( ! mod )
        return predecessor;

    // A global variables with an init statement since they are effectively statements.
    for ( auto* decl : mod->declarations() ) {
        auto* global = decl->tryAs<declaration::GlobalVariable>();
        if ( ! global )
            continue;

        if ( auto* init = global->init() )
            predecessor = _addNodeForExpression(predecessor, global, init);
        else {
            auto stmt = _getOrAddNode(global);
            _addEdge(predecessor, stmt);
            predecessor = stmt;
        }
    }

    return predecessor;
}

GraphNode CFG::_addParameters(GraphNode predecessor, const Node& root) {
    auto* p = root.parent();
    if ( ! p )
        return predecessor;

    auto* fn = p->tryAs<Function>();
    if ( ! fn )
        return predecessor;

    // Add parameters.
    for ( auto* param : fn->ftype()->parameters() ) {
        if ( ! param )
            continue;

        auto d = _getOrAddNode(param);
        _addEdge(predecessor, d);
        predecessor = d;
    }

    switch ( fn->ftype()->flavor() ) {
        case type::function::Flavor::Method: {
            type::Struct* struct_ = nullptr;

            if ( auto* field = fn->parent()->tryAs<declaration::Field>() )
                struct_ = field->linkedType(_context)->as<type::Struct>();
            else {
                auto* fdecl = fn->parent()->as<declaration::Function>();
                assert(fdecl);
                struct_ =
                    fdecl->linkedDeclaration(_context)->as<declaration::Type>()->type()->type()->as<type::Struct>();
            }

            // Add implicit `self` parameter for methods.
            auto d = _getOrAddNode(struct_->self());
            _addEdge(predecessor, d);
            predecessor = d;

            // Add unit parameters which are implicitly in scope.
            for ( auto* p : struct_->parameters() ) {
                auto n = _getOrAddNode(p);
                _addEdge(predecessor, n);
                predecessor = n;
            }

            break;
        }

        case type::function::Flavor::Hook: [[fallthrough]];
        case type::function::Flavor::Function: {
            break; // Nothing.
        }
    }

    return predecessor;
}

GraphNode CFG::_addBlock(GraphNode predecessor, const Nodes& stmts, const Node* scope) {
    // If `children` directly has any statements which change control flow like
    // `throw`, `return`, or `goto` any statements after that are unreachable. To model
    // such ASTs we add a flow with all statements up to the "last" semantic
    // statement (either the last child or the control flow statement) to the
    // CFG under `parent`. Statements after that are added as children without
    // parents, and mixed with the previous flow.

    // After this block `last` is the last reachable statement, either end of
    // children or a control flow statement.
    auto last = std::ranges::find_if(stmts, [](auto* c) {
        return c && c->template isAnyOf<statement::Return,
                                        statement::Throw,
                                        statement::Continue,
                                        statement::Break,
                                        statement::Goto>();
    });
    const bool has_dead_flow = last != stmts.end();
    if ( has_dead_flow )
        last = std::next(last);

    // Node this block will eventually flow into.
    auto scope_end = _getOrAddNode(_createMetaNode<End>(scope));

    // Add all statements which are part of the normal flow.
    for ( auto* c : (last != stmts.end() ? Nodes(stmts.begin(), last) : stmts) ) {
        if ( ! c )
            continue;

        if ( auto* while_ = c->tryAs<statement::While>() )
            predecessor = _addWhile(predecessor, *while_, scope_end);

        else if ( auto* for_ = c->tryAs<statement::For>() )
            predecessor = _addFor(predecessor, *for_);

        else if ( auto* if_ = c->tryAs<statement::If>() )
            predecessor = _addIf(predecessor, *if_);

        else if ( auto* switch_ = c->tryAs<statement::Switch>() )
            predecessor = _addSwitch(predecessor, *switch_);

        else if ( auto* try_catch = c->tryAs<statement::Try>() )
            predecessor = _addTryCatch(predecessor, *try_catch);

        else if ( auto* throw_ = c->tryAs<statement::Throw>() )
            predecessor = _addThrow(predecessor, *throw_, scope_end);

        else if ( auto* return_ = c->tryAs<statement::Return>() )
            predecessor = _addReturn(predecessor, *return_);

        else if ( auto* goto_ = c->tryAs<statement::Goto>() )
            predecessor = _addGoto(predecessor, *goto_);

        else if ( auto* label = c->tryAs<statement::Label>() ) {
            // Gotos may have created the node already.
            auto n = _getOrAddNode(label);
            _addEdge(predecessor, n);
            predecessor = n;
        }

        else if ( c->isA<statement::Continue>() || c->isA<statement::Break>() )
            // `continue`/`break` statements only add flow, but no data.
            ; // Nothing.

        else if ( auto* call = c->tryAs<operator_::function::Call>() )
            predecessor = _addCall(predecessor, *call);

        else if ( auto* block = c->tryAs<statement::Block>() )
            predecessor = _addBlock(predecessor, block->statements(), block);

        else if ( auto* expr = c->tryAs<statement::Expression>() )
            predecessor = _addNodeForExpression(predecessor, expr, expr->expression());

        else if ( auto* stmt = c->tryAs_<Statement>() ) {
            GraphNode cc;

            if ( auto* decl = stmt->tryAs<statement::Declaration>() ) {
                // Store the declaration instead of the full statement so we
                // can refer to it from parts working with declarations.
                if ( auto* local = decl->declaration()->tryAs<declaration::LocalVariable>(); local && local->init() )
                    cc = _addNodeForExpression(predecessor, decl->declaration(), local->init());
                else {
                    cc = _getOrAddNode(decl->declaration());
                    _addEdge(predecessor, cc);
                }
            }

            else {
                cc = _getOrAddNode(stmt);
                _addEdge(predecessor, cc);
            }

            auto x = _addBlock(predecessor, stmt->children(), stmt);

            // We might have added a dead edge to a `ScopeEnd` with
            // `add_block`, clean it up again.
            if ( x.get() && x->isA<End>() )
                _graph.removeNode(x->identity());

            predecessor = cc;
        }
    }

    // Add unreachable flows.
    if ( has_dead_flow && last != stmts.end() ) {
        auto next = _addBlock(GraphNode(), Nodes{last, stmts.end()}, scope);
        auto mix = _getOrAddNode(_createMetaNode<Flow>());
        _addEdge(predecessor, mix);
        _addEdge(next, mix);
        predecessor = mix;
    }

    // Connect the scope end to prevent leaking of locals out of their blocks.
    _addEdge(predecessor, scope_end);
    predecessor = scope_end;

    return predecessor;
}

GraphNode CFG::_addFor(GraphNode predecessor, const statement::For& for_) {
    const auto& sequence = _addNodeForExpression(predecessor, for_.sequence(), for_.sequence());

    const auto& local = _getOrAddNode(for_.local());
    _addEdge(sequence, local);

    auto body_end = _addBlock(local, for_.body()->children(), for_.body());
    _addEdge(body_end, sequence);

    auto scope_end = _getOrAddNode(_createMetaNode<End>(&for_));
    _addEdge(sequence, scope_end);

    return scope_end;
}

GraphNode CFG::_addWhile(GraphNode predecessor, const statement::While& while_, GraphNode /*scope_end*/) {
    if ( auto* init = while_.init() )
        predecessor = _addNodeForExpression(predecessor, init, init->init());

    auto loop_head = _getOrAddNode(_createMetaNode<Flow>());
    _addEdge(predecessor, loop_head);
    predecessor = loop_head;

    if ( auto* c = while_.condition() )
        predecessor = _addNodeForExpression(predecessor, c, c);

    auto body_end = _addBlock(predecessor, while_.body()->children(), while_.body());
    _addEdge(body_end, loop_head);

    auto mix = _getOrAddNode(_createMetaNode<Flow>());
    _addEdge(predecessor, mix);

    if ( auto* else_ = while_.else_() ) {
        const auto& else_end = _addBlock(predecessor, else_->children(), else_);
        _addEdge(else_end, mix);
    }

    return mix;
}

GraphNode CFG::_walkExpression(GraphNode predecessor, Expression* expr, bool add_node) {
    if ( auto* lor = expr->tryAs<expression::LogicalOr>() ) {
        auto lhs = _walkExpression(predecessor, lor->op0());
        auto merge = _getOrAddNode(_createMetaNode<Flow>());
        _addEdge(lhs, merge);
        auto rhs = _walkExpression(lhs, lor->op1());
        _addEdge(rhs, merge);
        return merge;
    }

    if ( auto* land = expr->tryAs<expression::LogicalAnd>() ) {
        auto lhs = _walkExpression(predecessor, land->op0());
        auto merge = _getOrAddNode(_createMetaNode<Flow>());
        _addEdge(lhs, merge);
        auto rhs = _walkExpression(lhs, land->op1());
        _addEdge(rhs, merge);
        return merge;
    }

    if ( auto* ternary = expr->tryAs<expression::Ternary>() ) {
        auto cond = _walkExpression(predecessor, ternary->condition());
        auto true_ = _walkExpression(cond, ternary->true_());
        auto false_ = _walkExpression(cond, ternary->false_());
        auto merge = _getOrAddNode(_createMetaNode<Flow>());
        _addEdge(true_, merge);
        _addEdge(false_, merge);
        return merge;
    }

    if ( auto* assign = expr->tryAs<expression::Assign>() ) {
        predecessor = _walkExpression(predecessor, assign->source(), false);
        auto n = _getOrAddNode(expr);
        _addEdge(predecessor, n);
        return n;
    }

    auto walk_children = [&](auto&& self, Node* node) -> void {
        for ( auto* child : node->children() ) {
            if ( ! child || child->isA<QualifiedType>() )
                continue;

            if ( auto* child_expr = child->tryAs<Expression>() )
                predecessor = _walkExpression(predecessor, child_expr, false);
            else
                self(self, child);
        }
    };

    walk_children(walk_children, expr);

    if ( add_node ) {
        auto n = _getOrAddNode(expr);
        _addEdge(predecessor, n);
        return n;
    }

    return predecessor;
}

GraphNode CFG::_addNodeForExpression(GraphNode predecessor, GraphNode node, Expression* expr) {
    // When the node is the expression itself (e.g., if/while conditions),
    // delegate fully so `||`/`&&` at the top level produce branch nodes
    // instead of a single flat node.
    if ( node.get() == expr )
        return _walkExpression(predecessor, expr);

    if ( expr )
        predecessor = _walkExpression(predecessor, expr, false);
    auto n = _getOrAddNode(node);
    _addEdge(predecessor, n);
    return n;
}

GraphNode CFG::_addIf(GraphNode predecessor, const statement::If& if_) {
    if ( auto* init = if_.init() )
        predecessor = _addNodeForExpression(predecessor, init, init->init());

    auto condition = _addNodeForExpression(predecessor, if_.condition(), if_.condition());

    auto mix = _getOrAddNode(_createMetaNode<Flow>());
    auto true_end = _addBlock(condition, if_.true_()->children(), if_.true_());

    _addEdge(true_end, mix);

    if ( auto* false_ = if_.false_() ) {
        auto false_end = _addBlock(condition, false_->children(), false_);
        _addEdge(false_end, mix);
    }

    else
        _addEdge(condition, mix);

    return mix;
}

GraphNode CFG::_addTryCatch(GraphNode predecessor, const statement::Try& try_catch) {
    auto try_ = _addBlock(predecessor, try_catch.body()->children(), try_catch.body());

    // Connect into node combining flows from `try` and `catch` blocks.
    auto mix_after = _getOrAddNode(_createMetaNode<Flow>());
    _addEdge(try_, mix_after);

    // Any point in the body may throw, even before an assignment completes or a `return` leaves. These edges
    // skip the body's scope end, which is fine since catches can't name its locals.
    auto mix_into_catches = _getOrAddNode(_createMetaNode<Flow>());
    _addEdge(predecessor, mix_into_catches);

    std::vector<const Node*> todo = {try_catch.body()};
    while ( ! todo.empty() ) {
        const auto* n = todo.back();
        todo.pop_back();

        if ( const auto* x = _graph.getNode(n->identity()) )
            _addEdge(*x, mix_into_catches);

        for ( const auto* c : n->children() ) {
            if ( c )
                todo.push_back(c);
        }
    }

    for ( auto* catch_ : try_catch.catches() ) {
        auto catch_end = _addBlock(mix_into_catches, catch_->body()->children(), catch_);

        _addEdge(catch_end, mix_after);
    }

    return mix_after;
}

GraphNode CFG::_addSwitch(GraphNode predecessor, const statement::Switch& switch_) {
    const auto& condition = _addNodeForExpression(predecessor, switch_.condition(), switch_.condition()->init());

    auto mix = _getOrAddNode(_createMetaNode<Flow>());

    GraphNode prev = condition;
    for ( auto* case_ : switch_.cases() ) {
        GraphNode case_block;

        // We work on the preprocessed expressions so we can properly
        // access e.g., reads of the switch condition.
        const auto expressions = case_->preprocessedComparisonOperators();

        if ( ! expressions.empty() ) {
            auto mix_expr = _getOrAddNode(_createMetaNode<Flow>());

            for ( auto* x : expressions ) {
                auto g = _addNodeForExpression(prev, x, x);
                _addEdge(g, mix_expr);
                prev = g;
            }

            case_block = _addBlock(mix_expr, case_->body()->children(), case_->body());
        }

        else
            case_block = _addBlock(prev, case_->body()->children(), case_->body());

        _addEdge(case_block, mix);
    }

    // Default fallthrough
    if ( ! switch_.default_() )
        _addEdge(prev, mix);

    return mix;
}

GraphNode CFG::_addReturn(GraphNode predecessor, const statement::Return& return_) {
    auto r = _addNodeForExpression(predecessor, const_cast<statement::Return*>(&return_), return_.expression());
    _addEdge(r, _end);

    return _end;
}

GraphNode CFG::_addGoto(GraphNode predecessor, statement::Goto& goto_) {
    auto g = _getOrAddNode(&goto_);
    _addEdge(predecessor, g);

    auto* label = goto_.linkedLabel();
    if ( ! label )
        return _end;

    // Labels are top-level, so the jump leaves the top-level statement
    // holding the goto. Flow through its end so its locals die.
    const Node* outer = &goto_;
    while ( outer->parent() && outer->parent() != label->parent() )
        outer = outer->parent();

    if ( outer != &goto_ ) {
        auto scope_end = _getOrAddNode(_createMetaNode<End>(outer));
        _addEdge(g, scope_end);
        g = scope_end;
    }

    _addEdge(g, _getOrAddNode(label));

    return _end;
}

GraphNode CFG::_addThrow(GraphNode predecessor, statement::Throw& throw_, GraphNode scope_end) {
    if ( auto* expression = throw_.expression() ) {
        auto expr = _addNodeForExpression(predecessor, expression, expression);
        _addEdge(expr, scope_end);
    }
    else
        _addEdge(predecessor, scope_end);

    return scope_end;
}

GraphNode CFG::_addCall(GraphNode predecessor, operator_::function::Call& call) {
    return _addNodeForExpression(predecessor, &call, &call);
}

GraphNode CFG::_getOrAddNode(GraphNode n) {
    if ( const auto* x = _graph.getNode(n->identity()) )
        return *x;

    _graph.addNode(n, n->identity());
    return n;
}

void CFG::_addEdge(const GraphNode& from, const GraphNode& to) {
    if ( ! from.get() || ! to.get() )
        return;

    // The end node does not have outgoing edges.
    if ( from == _end )
        return;

    if ( const auto& xs = _graph.neighborsDownstream(from->identity());
         xs.end() != std::ranges::find_if(xs, [&](const auto& t) { return t == to->identity(); }) )
        return;
    else {
        _graph.addEdge(from->identity(), to->identity());
        return;
    }
}

void CFG::removeNode(Node* node) {
    auto id = node->identity();

    const auto& out = _graph.neighborsDownstream(id);
    const auto& in = _graph.neighborsUpstream(id);

    // Create new edges between incoming and outgoing nodes.
    for ( const auto& i : in ) {
        for ( const auto& o : out )
            _graph.addEdge(i, o);
    }

    _graph.removeNode(id);
}

std::string CFG::dot(bool omit_dataflow) const {
    std::stringstream ss;

    ss << "digraph {\n";

    std::unordered_map<uintptr_t, size_t> node_ids; // Deterministic node ids.

    std::vector<GraphNode> sorted_nodes;
    std::transform(_graph.nodes().begin(), _graph.nodes().end(), std::back_inserter(sorted_nodes), [](const auto& p) {
        return p.second.value;
    });
    std::ranges::sort(sorted_nodes, [](const GraphNode& a, const GraphNode& b) {
        return a.get() && b.get() && a->identity() < b->identity();
    });

    auto escape = [](std::string_view s) { return rt::escapeUTF8(s, rt::render_style::UTF8::EscapeQuotes); };

    for ( const auto& n : sorted_nodes ) {
        auto id = node_ids.size();
        node_ids.insert({n->identity(), id});

        std::optional<std::string> xlabel;
        if ( auto it = _dataflow.find(n); ! omit_dataflow && it != _dataflow.end() ) {
            const auto& transfer = it->second;

            auto read = [&] {
                auto xs = util::toVector(transfer.read |
                                         std::views::transform([&](auto* decl) { return escape(decl->id()); }));
                std::ranges::sort(xs);
                if ( ! xs.empty() )
                    return util::fmt("read: [%s]", util::join(xs, ", "));
                else
                    return std::string();
            }();

            auto write = [&] {
                auto xs = util::toVector(transfer.write |
                                         std::views::transform([&](auto* decl) { return escape(decl->id()); }));
                std::ranges::sort(xs);
                if ( ! xs.empty() )
                    return util::fmt("write: [%s]", util::join(xs, ", "));
                else
                    return std::string();
            }();

            auto gen = [&] {
                auto xs = util::toVector(transfer.gen | std::views::transform([&](const auto& kv) {
                                             const auto& [decl, node] = kv;
                                             return util::fmt("%s: %s", escape(decl->id()), escape(node->print()));
                                         }));
                std::ranges::sort(xs);
                if ( ! xs.empty() )
                    return util::fmt("gen: [%s]", util::join(xs, ", "));
                else
                    return std::string();
            }();

            auto to_str = [&](const auto& xs) {
                std::vector<std::string> ys;
                for ( const auto& [decl, stmts] : xs ) {
                    std::vector<std::string> xs;
                    for ( const auto& stmt : stmts )
                        xs.push_back(escape(stmt->print()));
                    std::ranges::sort(xs);
                    ys.push_back(util::fmt("%s: %s", decl->id(), util::join(xs, ", ")));
                }

                std::ranges::sort(ys);
                return util::join(ys, ", ");
            };

            auto kill = [&]() -> std::string {
                if ( transfer.kill.empty() )
                    return "";
                return util::fmt("kill: [%s]", to_str(transfer.kill));
            }();

            auto in_out = [&]() -> std::string {
                return util::fmt("in: [%s] out: [%s]", to_str(transfer.in), to_str(transfer.out));
            }();

            auto aliases = [&] {
                auto xs = util::toVector(transfer.maybe_alias |
                                         std::views::transform([&](auto* decl) { return escape(decl->id()); }));
                std::ranges::sort(xs);
                if ( ! xs.empty() )
                    return util::fmt("aliases: [%s]", util::join(xs, ", "));
                else
                    return std::string();
            }();

            auto keep = [&]() -> std::string { return transfer.keep ? "keep" : ""; }();

            xlabel = util::fmt("xlabel=\"%s\"",
                               util::join(
                                   std::vector{
                                       std::move(read),
                                       std::move(write),
                                       std::move(gen),
                                       std::move(kill),
                                       std::move(in_out),
                                       std::move(aliases),
                                       std::move(keep),
                                   } | std::views::filter([](const auto& x) { return ! x.empty(); }),
                                   " "));
        }

        if ( const auto* meta = n->tryAs<MetaNode>() ) {
            if ( meta->isA<Start>() )
                ss << util::fmt("    %s [label=start shape=Mdiamond %s];\n", id, xlabel ? *xlabel : "");

            else if ( meta->isA<Flow>() )
                ss << util::fmt("    %s [shape=point %s];\n", id, xlabel ? *xlabel : "");

            else if ( const auto* scope = meta->tryAs<End>() )
                ss << util::fmt("    %s [label=\"end %s\" shape=triangle %s];\n",
                                id,
                                scope->scope->meta().location(),
                                xlabel ? *xlabel : "");

            else
                util::cannotBeReached();
        }

        else {
            ss << util::fmt("    %s [label=\"%s\" %s];\n", id, escape(n->print()), xlabel ? *xlabel : "");
        }
    }

    // Convert edge set into an ordinary map for deterministic sorting.
    for ( const auto& [id, e] : std::map(_graph.edges().begin(), _graph.edges().end()) ) {
        const auto& [from_, to_] = e;
        const auto* from = _graph.getNode(from_);
        const auto* to = _graph.getNode(to_);
        assert(from);
        assert(to);
        ss << util::fmt("    %s -> %s [label=\"%s\"];\n",
                        node_ids.at((*from)->identity()),
                        node_ids.at((*to)->identity()),
                        id);
    }

    ss << "}";

    return ss.str();
}

namespace {

struct DataflowVisitor : visitor::PreOrder {
    DataflowVisitor(GraphNode root_, const CFG::Graph& graph_) : root(root_), graph(graph_) {}

    GraphNode root;
    const CFG::Graph& graph;

    Transfer transfer;

    void operator()(statement::Assert*) override { transfer.keep = true; }
    void operator()(statement::Comment*) override { transfer.keep = true; }
    void operator()(statement::SetLocation*) override { transfer.keep = true; }
    void operator()(statement::Throw*) override { transfer.keep = true; }
    void operator()(statement::Return*) override { transfer.keep = true; }
    void operator()(statement::Yield*) override { transfer.keep = true; }
    void operator()(statement::Goto*) override { transfer.keep = true; }
    void operator()(statement::Label*) override { transfer.keep = true; }

    // Joint backend for function and member call visitors.
    void processCall(const node::Set<type::function::Parameter>& formal_args,
                     const node::Range<hilti::Expression>& args) {
        assert(args.size() == formal_args.size()); // The call should match the signature.

        for ( size_t i = 0; i < formal_args.size(); ++i ) {
            auto* formal_arg = formal_args[i];
            auto* arg = args[i];

            switch ( formal_arg->kind() ) {
                case parameter::Kind::Unknown: [[fallthrough]];
                case parameter::Kind::Copy: [[fallthrough]];
                case parameter::Kind::In: break;

                case parameter::Kind::InOut: {
                    auto* name = arg->tryAs<expression::Name>();
                    if ( ! name )
                        break;

                    auto* decl = name->resolvedDeclaration();
                    if ( ! decl )
                        break;

                    transfer.gen[decl] = root;
                    break;
                };
            }
        }

        // Since we do not know whether the called function is pure always keep it.
        // TODO(bbannier): remove calls to pure functions.
        transfer.keep = true;
    }

    void operator()(operator_::function::Call* call) override {
        auto* fun = call->op0()->as<expression::Name>();
        auto* decl = fun->resolvedDeclaration();
        assert(decl); // Input should be fully resolved.

        const auto& formal_args = decl->as<declaration::Function>()->function()->ftype()->parameters();
        const auto& args = call->op1()->as<expression::Ctor>()->ctor()->as<ctor::Tuple>()->value();
        processCall(formal_args, args);
    }

    void operator()(operator_::struct_::MemberCall* call) override {
        const auto& formal_args = static_cast<const struct_::MemberCall&>(call->operator_())
                                      .declaration()
                                      ->type()
                                      ->type()
                                      ->as<type::Function>()
                                      ->parameters();

        const auto& args = call->op2()->as<expression::Ctor>()->ctor()->as<ctor::Tuple>()->value();
        processCall(formal_args, args);
    }

    void operator()(Expression* expression) override {
        // Expressions used as CFG nodes for control flow (e.g., `||`/`&&` branch
        // conditions) must be kept. Assign expressions also get their own CFG
        // nodes but only for ordering; they are removable like statements.
        if ( expression == root.get() && ! expression->isA<expression::Assign>() )
            transfer.keep = true;
    }

    void operator()(expression::Name* name) override {
        auto* decl = name->resolvedDeclaration();
        if ( ! decl )
            return;

        // Ignore a few name kinds we are not interested in tracking.
        if ( decl->isAnyOf<declaration::Constant, declaration::Function, declaration::Type>() )
            return;

        auto* node = root.get();
        // If the statement was a simple `Expression` unwrap it to get the more specific node.
        if ( auto* expr = node->tryAs<statement::Expression>() )
            node = expr->expression();

        // Check whether the name was used in an assignment.
        {
            // Figure out which side of the assignment this name is on.
            Node* node = name;
            while ( node ) {
                if ( auto* assign_ = node->tryAs<expression::Assign>() ) {
                    if ( contains(*assign_->target(), *name) ) {
                        transfer.write.insert(decl);

                        if ( ! cfg::isInsideSubCFGNode(assign_, root.get(), graph) )
                            transfer.gen[decl] = root;

                        // If the assignment is to a member, mark the whole
                        // struct as read to encode that we still depend on the
                        // previous state of all the other member fields.
                        if ( assign_->target()->isA<operator_::struct_::MemberNonConst>() )
                            transfer.read.insert(decl);

                        // If we assign to a field (which should be `static`)
                        // we have a non-local side effect.
                        if ( decl->isA<declaration::Field>() )
                            transfer.keep = true;
                    }

                    if ( contains(*assign_->source(), *name) )
                        transfer.read.insert(decl);
                }

                if ( node == root.get() )
                    break;

                node = node->parent();
            }
        }

        if ( node->isA<expression::Assign>() ) {
            // Nothing, handled above.
        }

        else if ( node->isA<statement::Declaration>() )
            // Names in declaration statements appear on the RHS.
            transfer.read.insert(decl);

        else if ( auto* d = node->tryAs<Declaration>() ) {
            // Names in declaration statements appear on the RHS.
            transfer.read.insert(decl);

            // If we declare a local variable record possible aliasing.
            UnqualifiedType* type = nullptr;

            if ( auto* local = d->tryAs<declaration::LocalVariable>() )
                type = local->type()->type();
            else if ( auto* global = d->tryAs<declaration::GlobalVariable>() )
                type = global->type()->type();

            if ( type && type->isAliasingType() )
                transfer.maybe_alias.insert(decl);
        }

        else if ( node->isAnyOf<operator_::struct_::MemberNonConst,
                                operator_::struct_::MemberConst,
                                operator_::union_::MemberNonConst,
                                operator_::union_::MemberConst>() )
            transfer.read.insert(decl);

        else if ( node->isAnyOf<statement::Return,
                                expression::LogicalOr,
                                expression::LogicalAnd,
                                expression::LogicalNot,
                                expression::Name,
                                statement::Assert>() )
            // Simply flows a value but does not generate or kill any.
            transfer.read.insert(decl);

        else if ( auto* operator_ = node->tryAs<expression::ResolvedOperator>();
                  operator_ && isConstOperand(operator_, name) )
            transfer.read.insert(decl);

        else {
            // All other nodes use the current decl, and are marked as unremovable.
            transfer.keep = true;
            transfer.read.insert(decl);
            transfer.write.insert(decl);
        }
    }

    void operator()(expression::ResolvedOperator* x) override {
        auto decl_for_name = [&](Node* n) -> Declaration* {
            assert(n);

            // If we do not directly have a name unwrap it.
            if ( auto* child = n->child(0) )
                n = child;

            if ( ! n )
                return nullptr;

            auto* name = n->tryAs<expression::Name>();
            if ( ! name )
                return nullptr;

            auto lookup = scope::lookupID<Declaration>(name->id(), root.get(), "declaration");
            if ( ! lookup )
                return nullptr;

            auto [decl, _] = lookup.value();
            return decl;
        };

        switch ( x->operator_().kind() ) {
            // If we access a member mark the whole value as used. We need to
            // do this so that a write to a single field does not invalidate
            // writes to other members.
            case operator_::Kind::Member: [[fallthrough]];
            case operator_::Kind::HasMember: [[fallthrough]];
            case operator_::Kind::TryMember: {
                auto* op1 = x->op1();
                if ( ! op1 )
                    break;

                auto* member = x->op1()->tryAs<expression::Member>();
                if ( ! member )
                    break;

                auto* op0 = decl_for_name(x->op0());
                if ( ! op0 )
                    break;

                transfer.read.insert(op0);
                return;
            }

            case operator_::Kind::Index: {
                auto* op0 = decl_for_name(x->op0());
                if ( ! op0 )
                    return;

                transfer.read.insert(op0);
                return;
            }
            case operator_::Kind::IndexAssign: {
                auto* op0 = decl_for_name(x->op0());
                if ( ! op0 )
                    return;

                transfer.read.insert(op0);
                transfer.write.insert(op0);
                return;
            }

            default:
                // Nothing.
                break;
        }
    }

    void operator()(statement::Declaration* x) override { transfer.gen[x->declaration()] = root; }

    void operator()(declaration::GlobalVariable* x) override { transfer.gen[x] = root; }

    void operator()(declaration::LocalVariable* x) override {
        transfer.gen[x] = root;

        // Keep locals of struct types with finalizer since it might have side effects.
        //
        // TODO(bbannier): Consider dropping even these if we can prove that
        // the finalizer has no side effects.
        if ( auto* s = x->type()->type()->tryAs<type::Struct>(); s && s->field("~finally") )
            transfer.keep = true;

        // Switch statements are reflected in the CFG as local variables and
        // different branches.
        //
        // TODO(bbannier): We currently model different switch cases as
        // separate branches, but removing a case would remove the whole switch
        // statement. Prevent that by explicitly requesting the variable
        // (which means also its switch statement) to be kept if we have any
        // cases.
        if ( auto* switch_ = x->parent()->tryAs<statement::Switch>(); switch_ && ! switch_->cases().empty() )
            transfer.keep = true;
    }
};
} // namespace

void CFG::_populateDataflow() {
    auto visit_node = [&](const GraphNode& n) -> Transfer {
        if ( n->isA<MetaNode>() )
            return {};

        auto v = DataflowVisitor(n, _graph);
        visitor::visit(v, n.get());

        return std::move(v.transfer);
    };

    // Populate uses and the gen sets.
    for ( const auto& [id, n] : _graph.nodes() ) {
        if ( n.value.get() )
            _dataflow[n.value] = visit_node(n.value);
    }

    { // Encode aliasing information.

        // Aliases must be symmetric and transitive, i.e., if `a` aliases
        // `b`, `b` will also alias `a`. If `c` aliases `b`, then `a` also
        // aliases `c`.
        auto worklist = postorder();
        // Reverse postorder will converge quickest for this forward dataflow
        // analysis. Dependent statements are further down in the ordering.
        std::ranges::reverse(worklist);

        while ( ! worklist.empty() ) {
            auto n = worklist.front();
            worklist.pop_front();

            auto& transfer = _dataflow.at(n);
            auto& current_aliases = transfer.maybe_alias;

            for ( const auto& alias : current_aliases ) {
                const auto* stmt = _graph.getNode(alias->identity());
                if ( ! stmt || ! stmt->get() || ! _dataflow.contains(*stmt) )
                    util::detail::internalError(
                        util::fmt("could not find CFG node for '%s' aliased in '%s'", alias->print(), n->print()));

                // Graph nodes either directly store a `Declaration` (for
                // globals), or `statement::Declaration` (for anything else).
                const auto* decl = n->tryAs<Declaration>();
                if ( ! decl ) {
                    if ( const auto* d = n->tryAs<const statement::Declaration>() )
                        decl = d->declaration();
                }
                if ( ! decl )
                    util::detail::internalError(util::fmt("could not get declaration from CFG node '%s'", n->print()));

                auto& alias_aliases = _dataflow.at(*stmt).maybe_alias;
                auto changed = alias_aliases.insert(const_cast<Declaration*>(decl)).second;

                // Now union them for transitive aliases (a->b->c, a also aliases c)
                changed |= unionAliases(alias_aliases, current_aliases, alias, const_cast<Declaration*>(decl));

                if ( changed )
                    worklist.push_back(*stmt);
            }
        }

        // Now copy the usage pattern to the aliased node.
        for ( auto& [n, transfer] : _dataflow ) {
            for ( const auto* r : transfer.read ) {
                const auto* stmt = _graph.getNode(r->identity());
                if ( ! stmt || ! stmt->get() || ! _dataflow.contains(*stmt) )
                    continue;

                for ( auto* alias : _dataflow.at(*stmt).maybe_alias )
                    transfer.read.insert(alias);
            }

            for ( const auto* w : transfer.write ) {
                const auto* stmt = _graph.getNode(w->identity());
                if ( ! stmt || ! stmt->get() || ! _dataflow.contains(*stmt) )
                    continue;

                for ( auto* alias : _dataflow.at(*stmt).maybe_alias )
                    transfer.write.insert(alias);
            }
        }
    }

    bool changed = false;
    do {
        changed = false;

        for ( auto& [n, transfer] : _dataflow ) {
            auto id = _graph.getNodeId(n);
            if ( ! id )
                util::detail::internalError(util::fmt(R"(could not determine ID of CFG node "%s")", n->print()));

            // Populate the in set.
            std::map<Declaration*, std::set<GraphNode>> new_in;
            for ( const auto& pid : _graph.neighborsUpstream(*id) ) {
                const auto* p = _graph.getNode(pid);
                if ( ! p )
                    util::detail::internalError(util::fmt(R"(CFG node "%s" is unknown)", pid));

                for ( const auto& [n, stmts] : _dataflow.at(*p).out ) {
                    auto* decl = n->as<Declaration>();
                    // Make sure the entry exists.
                    auto& in = new_in[decl];

                    // Add the incoming statements.
                    for ( const auto& stmt : stmts ) {
                        in.insert(stmt);
                    }
                }
            }

            if ( transfer.in != new_in ) {
                transfer.in = std::move(new_in);
                changed = true;
            }

            // Populate the kill set.

            // If we generate an update to a decl, all previous decls get killed and do not
            // propagate.
            for ( auto& [decl, g] : transfer.gen ) {
                if ( auto it = transfer.in.find(decl); it != transfer.in.end() ) {
                    const auto& [_, prev] = *it;

                    changed |= ! transfer.kill.contains(decl);
                    auto& kill = transfer.kill[decl];

                    for ( const auto& p : prev ) {
                        auto [_, inserted] = kill.insert(p);
                        changed |= inserted;
                    }
                }
            }

            // If the current node ends a scope, do not propagate declarations local to it.
            if ( const auto* scope_end = n->tryAs<End>() ) {
                for ( auto& [decl, stmts] : transfer.in ) {
                    if ( contains(*scope_end->scope, *decl) ) {
                        changed |= ! transfer.kill.contains(decl);
                        auto& kill = transfer.kill[decl];

                        for ( const auto& stmt : stmts ) {
                            auto [_, inserted] = kill.insert(stmt);
                            changed |= inserted;
                        }
                    }
                }
            }

            // Populate the out set.
            std::map<Declaration*, std::set<GraphNode>> new_out;

            for ( const auto& [decl, g] : transfer.gen )
                new_out[decl].insert(g);

            for ( const auto& [decl, stmt] : transfer.in ) {
                // Add the incoming statements to the out set.
                for ( const auto& in : stmt ) {
                    if ( transfer.kill.contains(decl) && transfer.kill.at(decl).contains(in) )
                        continue;

                    // Make sure the entry exists.
                    auto& out = new_out[decl];

                    out.insert(in);
                }
            }

            if ( transfer.out != new_out ) {
                transfer.out = std::move(new_out);
                changed = true;
            }
        }
    } while ( changed );
}

// Helper function to output control flow graphs for statements.
static std::string dataflowDot(ASTContext* context, const hilti::Statement& stmt) {
    auto cfg = CFG(context, &stmt);

    auto omit_dataflow = false;
    if ( const auto& env = rt::getenv("HILTI_OPTIMIZER_OMIT_CFG_DATAFLOW") )
        omit_dataflow = (*env == "1");

    return cfg.dot(omit_dataflow);
}

namespace {
// Helper class to print CFGs to a debug stream.
class PrintCfgVisitor : public visitor::PreOrder {
    ASTContext* _context = nullptr;
    logging::DebugStream _stream;

public:
    PrintCfgVisitor(ASTContext* context, logging::DebugStream stream) : _context(context), _stream(stream) {}

    void operator()(declaration::Function* f) override {
        if ( auto* body = f->function()->body() )
            HILTI_DEBUG(_stream, util::fmt("Function '%s'\n%s", f->id(), dataflowDot(_context, *body)));
    }

    void operator()(declaration::Module* m) override {
        if ( auto* body = m->statements() )
            HILTI_DEBUG(_stream, util::fmt("Module '%s'\n%s", m->id(), dataflowDot(_context, *body)));
    }
};
} // namespace

void cfg::dump(ASTContext* context, logging::DebugStream stream, ASTRoot* root) {
    auto v = PrintCfgVisitor(context, stream);
    visitor::visit(v, root);
}

// Given a block, returns the outer block (function body or module statements) and the module it is part of.
static std::pair<statement::Block*, declaration::Module*> outerBlockAndModule(statement::Block* block) {
    assert(block);

    if ( auto* function = block->parent<hilti::Function>() ) {
        auto* module = function->parent<declaration::Module>();
        return {function->body(), module};
    }
    else if ( auto* module = block->parent<declaration::Module>() )
        return {module->statements(), module};
    else
        return {nullptr, nullptr};
}

CFG* cfg::Cache::get(statement::Block* block_) {
    const auto& [block, module] = outerBlockAndModule(block_);
    if ( ! (block && module) )
        return nullptr;

    auto it = _blocks.find(block);
    if ( it == _blocks.end() ) {
        it = _blocks.emplace(block, std::make_pair(module, std::make_unique<CFG>(_context, block))).first;
        _modules[module].insert(block);
    }

    return it->second.second.get();
}

const cfg::Transfer* cfg::Cache::dataflow(const Expression* expr) {
    auto* stmt = expr->parent<Statement>();
    if ( ! stmt )
        return nullptr;

    auto* block = stmt->parent<statement::Block>();
    if ( ! block )
        return nullptr;

    const auto* cfg = get(block);
    if ( ! cfg )
        return nullptr;

    // The expression itself may be a CFG node (e.g., an assign), try that first.
    if ( const auto* node = cfg->graph().getNode(expr->identity()) )
        return &cfg->dataflow().at(*node);

    if ( const auto* node = cfg->graph().getNode(stmt->identity()) )
        return &cfg->dataflow().at(*node);

    return nullptr;
}

bool cfg::Cache::mayHaveSideEffects(const Expression* expr) {
    // Test statically for some expressions we know do not have side effects.
    // Once dataflow() is more precise, we can revisit if we want to keep the
    // static checks as well or rely entirely on dataflow information.
    if ( ! expr )
        return false;

    if ( const auto* ctor = expr->tryAs<expression::Ctor>() ) {
        if ( expr->isConstant() )
            return false;

        if ( ctor->ctor()->isA<ctor::Default>() && ! ctor->type()->type()->isMutable() )
            return false;
    }

    if ( const auto* coerced = expr->tryAs<expression::Coerced>() )
        return mayHaveSideEffects(coerced->expression());

    if ( expr->isA<expression::Name>() )
        return false;

    const auto* transfer = dataflow(expr);
    if ( ! transfer )
        return true;

    if ( transfer->keep )
        return true;

    if ( transfer->write.empty() && transfer->gen.empty() )
        return false;

    return true;
}

bool cfg::Cache::invalidate(statement::Block* block_) {
    const auto& [block, module] = outerBlockAndModule(block_);
    assert(block);

    auto i = _blocks.find(block);
    if ( i == _blocks.end() )
        return false;

    _blocks.erase(i);

    // If the block was already removed from the AST, we won't know the module
    // any more. But that's ok, we can just leave it in the module map, won't
    // do any harm.
    if ( module )
        _modules[module].erase(block);

    return true;
}

bool cfg::Cache::invalidate(declaration::Module* module) {
    auto m = _modules.find(module);
    if ( m == _modules.end() )
        return false;

    for ( auto* b : m->second )
        _blocks.erase(b);

    _blocks.erase(module->statements());
    _modules.erase(m);
    return true;
}

void cfg::Cache::prune() {
    std::vector<statement::Block*> to_delete;

    for ( auto& [block, cfg] : _blocks ) {
        if ( ! block->parent<declaration::Module>() )
            to_delete.push_back(block);
    }

    for ( auto* block : to_delete )
        invalidate(block);
}

void cfg::Cache::checkValidity() const {
    for ( const auto& [block, x] : _blocks ) {
        const auto& [module, cfg] = x;

        auto actual = cfg->dot(false);
        auto expected = CFG(_context, block).dot(false);

        if ( actual != expected ) {
            auto* decl = block->parent<Declaration>();
            assert(decl);

            std::ofstream("cfg.actual.dot") << actual;
            std::ofstream("cfg.expected.dot") << expected;

            logger().internalError(
                util::fmt("cfg::Cache::checkValidity: CFG for %s \"%s\" is not up to date (see cfg.actual.dot vs "
                          "cfg.expected.dot)",
                          decl->typename_(),
                          decl->id()));
        }
    }
}
