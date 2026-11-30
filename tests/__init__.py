import os

# Commands that read many members or messages run in a worker thread in production
# (dc_helpers.run_heavy); the tests run them in the calling thread.
os.environ.setdefault("BOUNCER_HEAVY_INLINE", "1")
