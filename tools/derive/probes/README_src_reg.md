# Why there is no src_reg probe

Two attempts, both withdrawn.

The first was void: only one candidate value reached the expression, so
dead-code elimination removed the others and the survivor was allocated the
same physical register every time. Nothing varied.

The second kept every value live, which fixed that — but changing which
register an instruction reads perturbs allocation and scheduling across the
whole kernel. Measured: one variant moved 16 bits over a 57-byte region with
its tail reordered, another changed the program length outright, 174 bytes to
172. That is not isolating a register field.

The reason is structural, and it bounds the method rather than the probe. A
minimal pair works when one semantic change maps to one encoding change. The
compiler chooses register assignment, so asking for a *different register* asks
it to re-solve allocation, and it is free to answer by moving other things.
Subtraction is measurable this way because the compiler must emit a subtract;
"use r2 instead of r1" is not something you can ask for.

Register fields are better recovered by correlation across many samples than
by minimal pairs: compile a large corpus, decode everything else, and look for
the field whose value tracks the operand identity the surrounding instructions
imply. That is a different technique and belongs in its own harness.

A weaker but sound intermediate step: the loads that feed an arithmetic
instruction carry the register numbers it will read. Establishing the load's
destination field first, then correlating it with the arithmetic instruction's
source slots across builds, identifies the source fields without ever asking
the compiler to reallocate.
