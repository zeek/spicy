// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <unordered_set>
#include <vector>

#include <spicy/compiler/detail/ir/package.h>

namespace spicy::detail::ir {

struct ReachableIds {
    std::unordered_set<uint32_t> regions;
    std::unordered_set<uint32_t> blocks;
    std::unordered_set<uint32_t> insts;

    std::vector<RegionId> duplicate_regions;
};

ReachableIds computeReachableIds(const Package& package);

} // namespace spicy::detail::ir
