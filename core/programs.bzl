load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library")

def program_with_library(name, library, deps):
    """A program that only calls `run` of a library in the same folder.

    Other packages can import the rules and lemmas of a library, and not those of a program.
    """
    rattle_library(
        name = library,
        srcs = native.glob(["src/**"], exclude = ["src/main.rt"]),
        deps = deps,
    )
    rattle_binary(
        name = name,
        srcs = ["src/main.rt"],
        proofs = [],
        specs = [],
        visibility = ["//visibility:public"],
        deps = [":" + library, "@rattle//library/std"],
    )
