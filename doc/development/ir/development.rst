.. _ir_development:

====================
Spicy IR Development
====================

The IR has a completely separate path from the standard Spicy/HILTI path in more ways than
one. First, the IR is in an entirely separate namespace and set of files, with only minimal
additions to Spicy's ``plugin.cc`` (among some other small additions). Second, the IR is
only executed with the ``--experimental-ir`` flag. Third, the IR will fall back to the
normal compilation path if it does not support the required constructs.

This will go over some important parts about how to work on the IR and what's left to do.

Working with the IR
===================

The primary way to get the IR is using the flag with the ``spicy-ir`` debug stream:

.. code:: bash

	$ spicyc test.spicy -p --experimental-ir -D spicy-ir >/dev/null

For an unsupported construct, the debug stream reports the reason for falling back.

.. code:: bash

	$ spicyc test.spicy -p --experimental-ir -D spicy-ir >/dev/null
    [debug/spicy-ir] found 1 root(s)
    [debug/spicy-ir] unsupported: parser unit 'Message' (only vectors of units are supported)
    [debug/spicy-ir] falling back to the standard code generator

Adding opcodes and tests
------------------------

Declare the opcode and its result rule in the table in ``ir/opcode.h``. Add the
emission case and its coverage classification in ``backends/hilti/backend.cc``.
Add verifier rules for invariants that the representation and the builder cannot
enforce.

Exercise parser behavior with a fixture in ``tests/spicy/ir``. The
``ir-execute`` script checks the IR route and compares ``spicy-driver`` output
with and without optimization. Pass ``-l`` to compare with the legacy path too.
Use doctests for malformed IR and cases that need to inspect the IR or emitted HILTI.

Debugging
---------

``ir::print(package)`` returns the whole package. Pass a ``FunctionId`` as the
second argument to print that function and its blocks.

At a breakpoint in the lowerer, call ``_body.dump()`` to inspect the current
body or ``_current_unit->dump()`` during parser emission. In the HILTI emitter,
``dumpValues()`` prints the values recorded so far. These methods write to
standard error.

Future debugging work includes block and instruction dumps, LLDB formatters,
per-instruction or per-block verification and optimization, optional verification
after each pass, CFG viewing, operand and use inspection, and printing only the
parts of the IR changed by a pass.

Current State
=============

The IR is currently in early stages, so coverage is narrow. Currently, the IR can represent
a subset of Spicy, only via HILTI as a backend. This subset includes some parsing
operations (a small number of integers, vectors, and subunits). It also includes basic
procedural code and control flow. The IR contains the building blocks to work with Zeek.

When new features are added, the list of capabilities outlined above should grow (at a
high-level). The list of features is deliberate and limited, based largely on what is
most important for benchmarks and real parsers.

The IR also has the building blocks for optimizations and thorough verification in place.
Once more language features are supported, optimizations can build alongside that work.

A reference interpreter is also on the table. This can live within Spicy and provide a
non-HILTI consumer for the IR, which would make it easier for backend writers to see how
to write their own. This reference interpreter could also provide useful evidence that
another path from C++ through HILTI would be worthwhile.
