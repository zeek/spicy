
.. _optimization:

============
Optimization
============

Behind the scenes, the Spicy compiler applies a number of optimization
techniques to the generated code to improve its performance based on
the Spicy features that a parser uses (or doesn't use). Most of these
optimizations do not change the semantics of the parser and hence
remain transparent to the user. However, the compiler also supports a
set of more aggressive optimizations that may affect the externally
visible behavior of the parser. When producing debug code with
``--debug``, the compiler keeps storage for all fields. Other
optimizations can still run.

The two main effects of these more aggressive optimizations are:

- When printing Spicy values through ``print`` (or other mechanisms
  that render values into string representations), some fields may be
  shown as ``(optimized out)`` with their values omitted. This means
  the optimizer decided to skip storing these fields because none of
  the compiled Spicy code uses them in a way that would affect the
  parser's behavior other than for display purposes.

  .. note::

        When developing a new parser, it's common to print out
        ``unit`` values to get a quick look at the data being parsed.
        Since seeing lots of ``(optimized out)`` isn't very helpful
        in that case, we recommend running the compiler with
        ``--debug`` during development to keep all field values available.

        Note that printing individual fields directly (e.g.,
        ``print foo.y``) will always show their values, since the
        field is now actually being used, which prevents the optimizer
        from eliding it.

- The compiler is free to change the public C++ API of the generated
  parser. This includes omitting parsed fields that aren't needed for
  the parser to function correctly, and changing the signatures of
  public functions. Host applications can use the
  :ref:`generic runtime API <host_applications_generic>` to discover the
  generated parser's actual fields, or declare the fields they require
  with ``export TYPE_ID::FIELD_ID;`` (see :ref:`statement_export`).
  Runtime introspection always reflects the generated code.

A type export (``export TYPE_ID;``) no longer guarantees its unit's
fields. If a host relied on that behavior or on ``--strict-public-api``,
export each unit field the host needs. The old strict API options are
deprecated and have no effect.

The ``&always-emit`` attribute still prevents a field from being
optimized out. Use ``export`` to declare a host-facing field API.
