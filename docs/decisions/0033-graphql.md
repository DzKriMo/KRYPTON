# 0033: GraphQL

Status: Accepted

## Context

A GraphQL API sends everything to one URL in a JSON body. Its pages use
a few operations, so browsing captures little of what the schema
offers, and the arguments of the operations it does capture are often
written into the query text, where the scanner cannot reach them. The
crawler (ADR 0015) can send an introspection query, but nothing used
the answer.

## Decision

1. **`krypton graphql --url` runs a job** of kind `graphql` that sends a
   full introspection query, reads the schema from the answer, and then
   sends one operation for each field of the query type: every argument
   declared as a variable, filled with a plain value of its type (text,
   small numbers, an enum's first value, input objects with their
   required fields), and the field's scalar fields selected. Mutations
   are sent only with `--mutations`, since they change data. At most 500
   operations are sent. MCP clients cannot start a run.
2. **Arguments are variables**, so each one is a JSON value the active
   scan already tests (ADR 0019), with its name, such as
   `variables.id`.
3. **A GraphQL operation that only reads is as safe as a GET.** A POST
   whose JSON body has a `query` with no top-level `mutation` or
   `subscription` is scanned and offered as a candidate without
   "methods that change data", and is never given stored values.
   Candidates to one URL are told apart by their bodies, so each
   operation is its own request.
4. **Passive checks** report introspection being on and errors that
   suggest real field names.

## Consequences

- Every query of a GraphQL API with introspection on can be scanned
  without browsing to it.
- Without introspection, only captured operations are tested; field
  suggestions are reported but not used to rebuild the schema.
- Arguments written into captured query text, not as variables, are
  still not insertion points.
