// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <spicy/compiler/detail/pir/ir/builder.h>

namespace spicy::detail::pir::test {

struct OneBytePipeline {
    ir::Package package;
    ir::TypeDeclId unit_decl;
    ir::DeclId field;
    ir::FunctionId fn;
    ir::BlockId block;
    ir::InstId state0;
    ir::InstId unit0;
    ir::SourceSpanId unit_span;
    ir::SourceSpanId field_span;
};

inline OneBytePipeline makeOneBytePipeline() {
    OneBytePipeline p;
    auto& sources = p.package.sourceManager();
    auto file = sources.internFile("one-byte.spicy");
    p.unit_span = sources.addSpan({.file = file, .begin_line = 3, .begin_column = 13, .end_line = 5, .end_column = 1});
    p.field_span = sources.addSpan({.file = file, .begin_line = 4, .begin_column = 5, .end_line = 4, .end_column = 17});

    auto builder = p.package.builder();
    p.unit_decl = builder.createUnitDecl("OneByte", p.unit_span);
    p.field = builder.createFieldDecl(p.unit_decl, "value", builder.uint8Type(), p.field_span);
    p.fn = builder.createParserFunction(p.unit_decl, p.unit_span);
    p.block = builder.createBlock(p.package.function(p.fn).root_region);
    p.state0 = builder.addArgument(p.fn, p.block, 0, p.unit_span);
    p.unit0 = builder.addUnitCreate(p.block, p.unit_decl, p.unit_span);
    return p;
}

inline OneBytePipeline makeOneByteParser() {
    auto p = makeOneBytePipeline();
    auto builder = p.package.builder();
    auto read = builder.addReadInteger(p.block, p.state0, ir::ReadIntegerPayload{.width = 8}, p.field_span);
    auto state = builder.addTupleGet(p.block, read, 0, p.field_span);
    auto value = builder.addTupleGet(p.block, read, 1, p.field_span);
    auto unit = builder.addPublishField(p.block, p.unit0, value, p.field, p.field_span);
    builder.addParserFinish(p.block, state, unit, p.unit_span);
    builder.addParserRoot(p.unit_decl, p.fn);
    return p;
}

} // namespace spicy::detail::pir::test
