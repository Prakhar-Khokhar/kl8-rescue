## Summary

<!-- What changed and why? Keep it short. -->

## Type of change

- [ ] Bug fix
- [ ] Feature / improvement
- [ ] Documentation / packaging / CI
- [ ] Offline test or simulator fixture
- [ ] Port / device target addition

## Safety checklist

- [ ] `efuse` and `seccfg` remain excluded from every write path.
- [ ] Raw preloader, invalid `UFS_BOOT` wrapper and failing vbmeta images are still refused.
- [ ] Asset hashes, partition-table match and UFS logical-unit bounds checks still fail closed.
- [ ] No vendor binaries, stock firmware, auth blobs, full dumps or real device data are included.
- [ ] No local paths, usernames, IMEI, serial numbers or account identifiers are included.
- [ ] New behavior is covered by synthetic tests in `tests/test_offline.py` (not real firmware).
- [ ] Docs/`CHANGELOG.md` updated if behavior, CLI flags or safety rules changed.

## Testing

<!-- Commands run and result. Note hardware/firmware only if relevant, without serial numbers. -->

- [ ] `python -m compileall -q kl8rescue tests`
- [ ] `python -m unittest discover -s tests -v`
- [ ] `python -m kl8rescue --work-dir .ci-work selftest`
- [ ] `python -m kl8rescue --help`

## Related issues

<!-- Fixes #... / Relates to #... -->
