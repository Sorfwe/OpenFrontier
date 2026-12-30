# Reproducing OpenFrontier

## Offline and disc-free

Run `python -m unittest -v` at the repository root. The suite checks synthetic structures and consistency of stored measurements. It cannot establish working gameplay or independently verify the disc.

## Reference catalogues

Use Git and Python 3.13. These commands fetch public repositories into an ignored folder. The scripts use the revisions in sources.json without checking out or executing OpenRAC code.

~~~sh
git clone --no-checkout https://github.com/OpenRAC/rac5-sm-decomp.git local/rac5-sm-decomp
git clone --no-checkout https://github.com/OpenRAC/rac-sac-decomp.git local/rac-sac-decomp
python references.py local --check
~~~

## Local PS2 measurements

Use your own USA SCUS_975.58 copy, with the boot file and BIN directory under local/disc. Install requirements-stage3.txt inside an isolated Python 3.13 environment. Never commit local files. No disc-dependent step runs in public CI.

~~~sh
python inspect_disc.py local/disc
python reuse.py local local/disc
python inventory.py local/disc
~~~

Inspect local/reuse.json. A name match suggests where to look. A byte match does not verify that external calls or relocated data behave identically.

## Optional local benchmark

Clone https://github.com/matt-kempster/m2c into local/m2c and check out c632946b8cfbe8fce442b522dba92dfa72f1f317. Substitute the actual path of your Zig 0.14.1 executable for ZIG_PATH. The first use of tiktoken may download its vocabulary. No model API is needed.

~~~sh
python hundred.py local/disc local/m2c/m2c.py ZIG_PATH
python hundred.py local/disc local/m2c/m2c.py ZIG_PATH --serial
python check_subset.py local/disc
~~~

Running report100.py overwrites results/*.csv, including local timing columns. Review diffs before staging. Do not upload output from local/. The 100 cases were selected by strata, not by uniform random sampling. Only four have the additional behavior checks in this benchmark.
