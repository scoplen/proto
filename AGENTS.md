# Repository guidance

Keep shared contracts self-contained. The workspace must build independently
of application source trees. Preserve unrelated changes and use synthetic data
in examples and test vectors.

Follow the [project principles](PROJECT_PRINCIPLES.md) and run the applicable
[checks](CONTRIBUTING.md#checks) with the pinned toolchain. Update generated
bindings through their source definitions. Do not push, publish crates, or
change shared history from an agent checkout.
