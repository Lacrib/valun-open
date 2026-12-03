# Wave 47 frozen baseline

These six modules are the pre-optimization sources from commit
`f95ff160376decf071798c9afa292b1eb840bac9`. Only relative import paths were
rewritten to allow side-by-side execution from this fixture directory.
The baseline bills/discovery/scan modules import the frozen bills,
market and presentment helpers where applicable. Other dependencies retain
their production implementations.

Keep these copies frozen. They are the independent before/after oracle for
`test/wave47-scale-10k-benchmark.unit.test.mjs`, including exact JSON ordering,
HTML and Atom bytes. They are test fixtures, never imported by the server.
