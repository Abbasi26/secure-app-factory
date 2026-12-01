# Design decisions

## 2026-12-01: ZIP entry containment

- Canonical full-path containment remains the traversal defense.
- Rooted entry syntax is rejected before target construction; separator normalization does not discard leading separators.
- Consecutive dots alone are valid file-name content.
- Rejection messages retain the original archive entry name.
- Tests create archives at runtime and keep possible outside paths within the test drive.
- Transactional extraction, link handling, and unrelated archive policies remain out of scope.
