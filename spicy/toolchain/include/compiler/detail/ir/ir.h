// Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

#pragma once

#include <string>
#include <variant>
#include <vector>

#include <hilti/ast/forward.h>
#include <hilti/ast/location.h>
#include <hilti/base/logger.h>
#include <hilti/base/result.h>

#include <spicy/ast/forward.h>
#include <spicy/compiler/detail/ir/diagnostic.h>
#include <spicy/compiler/detail/ir/internal-error.h>
#include <spicy/compiler/detail/ir/package.h>

namespace spicy::logging::debug {
inline const hilti::logging::DebugStream IR("spicy-ir");
} // namespace spicy::logging::debug

namespace spicy::detail::ir {

/** A construct that Spicy IR cannot represent yet. */
struct UnsupportedFeature {
    std::string feature;      /**< the construct's name */
    std::string reason;       /**< why Spicy IR cannot represent the construct */
    hilti::Location location; /**< where the construct appears in the source */
};

/** What a target adapter supplies for a foreign declaration that has no native symbol of its own. */
enum class TargetBindingKind {
    LinkedArtifactScope, /**< the `uint64` that identifies the linked artifact holding the compiled code */
};

/**
 * Associates a foreign declaration of the package with an implementation that the target adapter provides. The
 * declaration stays an ordinary foreign function to the package; only the target decides how to realize it.
 */
struct TargetBinding {
    ir::ForeignFunctionId function;
    TargetBindingKind kind;
};

/** Spicy IR construction succeeded and owns a self-contained package with no AST references. */
struct Success {
    ir::Package package;
    std::vector<TargetBinding> bindings;     /**< for the target adapter; not part of the package */
    std::vector<ir::Diagnostic> diagnostics; /**< user diagnostics in report order */
};

/**
 * Spicy IR cannot represent one or more constructs yet. This is the only outcome
 * that permits falling back to the standard code generator.
 */
struct Unsupported {
    std::vector<UnsupportedFeature> features;
};

/**
 * Malformed Spicy IR. Report `errors` and stop compilation.
 * Keep `package` only to resolve error locations.
 */
struct Error {
    ir::Package package;
    std::vector<ir::InternalError> errors;
};

/** The source has errors, so compilation must stop without falling back. */
struct Failed {
    ir::Package package; /**< holds the diagnostics' source spans */
    std::vector<ir::Diagnostic> diagnostics;
};

/**
 * Used to determine the status of Spicy IR build, for diagnostics or to see if
 * we should keep going with the build versus fallback.
 */
using BuildOutcome = std::variant<Success, Unsupported, Error, Failed>;

/**
 * Result of building Spicy IR. An error means construction itself failed, which
 * is fatal; only an `Unsupported` outcome permits falling back to the standard
 * code generator.
 */
using BuildResult = hilti::Result<BuildOutcome>;

/**
 * Entry point for experimental Spicy IR.
 *
 * This runs on a fully resolved and validated Spicy AST, before the standard
 * code generator begins transforming that AST into HILTI. The phase is
 * read-only: it never modifies the AST, and the standard Spicy-to-HILTI path
 * remains authoritative for the code that's eventually produced.
 *
 * The builder only reports what it was able to represent; deciding what to do
 * with an `Unsupported` outcome is up to the caller.
 *
 * Look-ahead errors in the units' grammars end in `Failed`, before lowering.
 *
 * @param builder builder of the AST to build Spicy IR for
 * @return the build's outcome
 */
BuildResult build(spicy::Builder* builder);

/**
 * Logs user diagnostics with their source locations and IDs. Skips warnings listed in `suppressed`.
 * Errors cannot be suppressed.
 *
 * @return true if any reported diagnostic is an error
 */
bool report(const ir::Package& package,
            const std::vector<ir::Diagnostic>& diagnostics,
            const std::vector<std::string>& suppressed);

} // namespace spicy::detail::ir
