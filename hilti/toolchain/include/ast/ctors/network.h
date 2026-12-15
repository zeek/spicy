// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <cstdint>
#include <utility>

#include <hilti/rt/types/address.h>
#include <hilti/rt/types/network.h>

#include <hilti/ast/ctor.h>
#include <hilti/ast/types/network.h>

namespace hilti::ctor {

/** AST node for a `network` ctor. */
class Network : public Ctor {
public:
    const auto& prefix() const { return _prefix; }
    const auto& length() const { return _length; }

    QualifiedType* type() const final { return child<QualifiedType>(0); }

    node::Properties properties() const final {
        auto p = node::Properties{{"value", to_string(hilti::rt::Network(_prefix, _length))}};
        return Ctor::properties() + std::move(p);
    }

    static auto create(ASTContext* ctx, hilti::rt::Address prefix, uint64_t length, const Meta& meta = {}) {
        return ctx->make<Network>(ctx,
                                  {QualifiedType::create(ctx, type::Network::create(ctx, meta), Constness::Const)},
                                  prefix,
                                  length,
                                  meta);
    }

protected:
    Network(ASTContext* ctx, Nodes children, hilti::rt::Address prefix, uint64_t length, Meta meta)
        : Ctor(ctx, NodeTags, std::move(children), std::move(meta)), _prefix(prefix), _length(length) {}

    HILTI_NODE_1(ctor::Network, Ctor, final);

private:
    hilti::rt::Address _prefix;
    uint64_t _length = 0;
};

} // namespace hilti::ctor
