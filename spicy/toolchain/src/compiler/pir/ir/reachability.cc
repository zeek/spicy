// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#include <spicy/compiler/detail/pir/ir/reachability.h>

namespace spicy::detail::pir::ir {

ReachableIds computeReachableIds(const Package& package) {
    ReachableIds reach;

    auto walk_region = [&](auto&& self, RegionId region_id) -> void {
        if ( ! package.isValid(region_id) )
            return;
        if ( ! reach.regions.insert(region_id.index).second ) {
            reach.duplicate_regions.push_back(region_id);
            return;
        }

        for ( auto block_id : package.region(region_id).blocks ) {
            reach.blocks.insert(block_id.index);
            for ( auto inst_id : package.block(block_id).instructions() ) {
                reach.insts.insert(inst_id.index);
                for ( auto child : package.inst(inst_id).regions )
                    self(self, child);
            }
        }
    };

    for ( const auto& fn : package.functions() )
        walk_region(walk_region, fn.root_region);

    return reach;
}

} // namespace spicy::detail::pir::ir
