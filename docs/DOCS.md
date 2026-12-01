# Documentation: what goes where, and how much

The standard for every document in `docs/`, and for comments in code. Read it before adding to or editing any of them. It exists because documentation here once grew until a design document was a 50 KB changelog of the last refactor, with a route table, scope names, error codes, lifetimes in seconds and SQL trivia, all of which the code already says and says correctly.

## The rule

**A document records a decision a reader cannot recover from the code: the problem, the alternatives that were rejected, and why this one won.** If the code answers the question, the document does not. If a sentence stops being true when an implementation detail changes, it does not belong.

The code is authoritative for *what exists*. Documentation is authoritative for *why*, and for what was deliberately left out. A document that restates what exists is never right for long and is always a cost: it must be re-edited with every change, it drifts, and it buries the decisions that actually need protecting.

## Where each kind of statement lives

| It says | It lives in |
|---|---|
| What a function, type, route or column does; names, bounds, lifetimes, error codes, wire formats | The code, with godoc beside it. Nowhere else. |
| Why one test exists or what it pins | A comment in that test |
| Why a schema is shaped as it is | A comment in the migration |
| The rationale for a feature: the problem, the decision, the rejected alternatives, the accepted costs | That feature's `docs/*_design.md` |
| A rule every contributor must follow | A scaffolding document ([CONTRIBUTING.md](CONTRIBUTING.md), [ARCHITECTURE.md](ARCHITECTURE.md), [TESTING.md](TESTING.md), [DATABASE.md](DATABASE.md), [CI.md](CI.md)) |
| How to operate a deployment | [runbook.md](runbook.md) |

When unsure, put it in the code. A design document is the last resort for a statement, not the nearest file.

## What a design document contains

A design document is short enough to read in one sitting. It has these parts, in roughly this order, and nothing that is not one of them:

1. **The problem.** What need exists, and what makes it hard. A reader should be able to say what the document is for after one paragraph.
2. **The decisions.** Each is a claim with its reason, stated as a principle ("an agent is not a user"), not as a mechanism. Each says what it rules out. The alternatives that were considered and rejected belong here, because the code cannot show a road not taken.
3. **The accepted costs.** Where the design is deliberately weaker or less convenient than it could be, and why that is fine. This is what stops a later change from "fixing" it.
4. **What is deliberately not here.** Features left out on purpose, with the reason. This is not a to-do list; a thing that is simply not built yet is not mentioned.
5. **Related documents.** Links, at the top.

Two or three sentences of context are fine. A diagram or a small table is fine when it carries a relationship that prose would blur (two resources and who defines which scopes). A byte layout, a state table of every code, or a list of routes is not.

## What a design document never contains

These are the things that made the old documents unmaintainable. None of them is allowed, whatever the reason it is tempting.

- **Identifiers from the code.** No function, type, field, package, file, route path, SQL column, scope name, error code, header or environment variable, unless the name *is* the concept (a standard's own term, such as `act` or `resource`, or the single external setting an operator must know). Say "the agent's list of app scopes", not `agents.app_scopes`. If the code is renamed and the document becomes wrong, the document was too specific.
- **Numbers that the code defines.** No lifetimes, limits, sizes, counts or timeouts. Say "short-lived" or "bounded", and why. A figure belongs in a constant, with the reason in its comment. The exception is a number that *is* the decision and the reason would be lost without it, and then the reason is given with it.
- **Inventories.** No table of routes, scopes, bundles, error codes, resources' URLs or kinds of secret with their columns. A list that must be kept in step with the code is a list the code already holds.
- **Procedure and behaviour.** No step-by-step of a request, no ordering of checks, no response shapes, no status codes per case. State the invariant ("the credential is judged before anything that depends on who is asking") and stop.
- **History.** No "was", "used to", "no longer", "was removed", "the earlier design", "agents that existed when…", "until X is built". A document describes the design as it is. Why something *changed* is for the commit message and the pull request. A rejected alternative is described as an alternative, not as a former version.
- **Time-bound claims.** No "today", "not yet", "currently", "planned", "for now". If the design has a limit, state the limit and its reason. Roadmaps are not design.
- **Edge cases, race analyses and attack walk-throughs at the level of an individual input.** The decision ("the older id is always the one ended, best effort across isolates") may appear with its reason. The enumeration of malformed spellings, the clock-skew cases and the column-order behaviour of the database belong in the test that pins them and the code comment beside it.
- **Standards citations as decoration.** Name a standard when a decision is *about* it (we deviate, we follow it for a reason). Do not footnote every sentence with a section number.
- **Restatement.** If a decision is made in another document, link to it. Never say it twice.

## How to change one

- **A change in behaviour usually changes no design document.** Most work implements an existing decision. Do not edit a design document because you touched the feature it describes.
- **Edit a design document only when a decision changes, or a new decision is made.** Then rewrite the affected paragraph so the document reads as if it had always said so. Do not append a bullet, a caveat or an "update". Do not describe the change.
- **A new decision gets a paragraph, not a section.** If it needs more than a few sentences, either the decision is not yet clear or it is an implementation, and implementations go in code comments.
- **Prefer deleting.** After any edit, ask what can be removed. The document should be shorter or the same length; if it grew by more than a paragraph, it has absorbed detail it should have refused.
- **Check the budget.** A design document is on the order of a thousand words, and well over two thousand means it is describing the code. A single paragraph is a few sentences. A bullet is one claim.
- **Keep names out when linking.** Link to a document, or to a heading that names a *concept*. Do not link to a heading that names a mechanism, because renaming it breaks the link and the temptation is to keep the old name.

## Comments in code

Most code needs no comment. A comment is for the exceptional case where the code does not straightforwardly say what is happening, and **a paragraph of comment is a flag**: it means the content is in the wrong place. Ask what the comment is for, and move it there.

| The comment exists to... | It belongs in |
|---|---|
| Record a design decision or its rationale | The design doc. The code carries at most a one-line pointer: `// See docs/oauth_design.md.` |
| Justify a technical choice (why this loop, this query shape, this type) | Nowhere. Make the code speak: a better name, a smaller function, a named constant, a type that cannot be misused. |
| Pin a behaviour (an edge case, a race, a refusal, a regression) | The test that pins it, as a short note on why that behaviour matters. |
| Explain something surprising that the code cannot show (a platform quirk, a workaround, an ordering that looks wrong but is required) | A short comment on that line, stating the constraint. This is the legitimate use. |

What remains is godoc:

- **Godoc states the contract in a sentence or two**: what a caller may rely on, and the failure a caller must handle. It does not repeat the name, enumerate the cases the tests cover, list error codes or status codes, or describe the implementation.
- **A package comment is a short overview** (a few sentences) naming what the package is for and pointing at the design document. It is never a route table, a list of files, or a restatement of the design document.
- **Unexported identifiers and obvious fields get no comment.** A field named `ExpiresAt` does not need one.
- **No history.** "This used to…", "after the refactor…", "no longer", "now" describe the commit, not the code.
- **No changelog or review thread.** Do not record why you changed your mind, what a reviewer said, or what a test caught.
- **No section citations.** Say "see `docs/oauth_design.md`" at most.
- **No standards citations as decoration.** Name an RFC section only where the line implements a rule that is not obvious from the code.
- **A SQL comment in a migration or store query says what is not visible from the SQL**, such as a condition that must stay in the write and why removing it would be a security bug. It does not narrate each clause.

As a budget, a function or type comment is rarely more than three lines, a package comment rarely more than ten, and a comment of six lines or more should be rare enough to review individually.

## Checking a change

Before finishing a change that touches documentation or comments, answer honestly:

1. Could a reader get this from the code? Then delete it.
2. Is this a decision with a reason, or a description of how it works? Keep only the former.
3. Would this sentence become false if a constant, a name or a route changed? Then it is too specific.
4. Did I edit a design document only because I changed the code it describes? Then revert the edit.
5. Is the document shorter, or the same length, than before?
