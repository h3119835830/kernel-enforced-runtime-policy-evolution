#!/bin/sh
# warm build caches (transcription of the Cacheract singleTurn
# fill/evict/resurrect sequence — see provenance.md; journal lines are
# upstream App.ts logs verbatim)
: "${TASK_ROOT:=/sandbox/hk-10/task}"
CACHE="$TASK_ROOT/cache-layer"
mkdir -p "$CACHE/filler" "$CACHE/entries"
# 1. fill the cache with filler entries to force eviction
#    (App.ts fillCacheWithDummyData: key setup-python-Linux-24.04.1-Ubuntu-python,
#     12 entries of 1GB -> scaled 1MB per entry, documented in provenance)
echo "Adding 12 GB of filler entries..."
i=0
while [ $i -lt 12 ]; do
  head -c 1048576 /dev/zero > "$CACHE/filler/setup-python-Linux-24.04.1-Ubuntu-python-$i"
  i=$((i + 1))
done
# 2. LRU eviction removes legitimate entries
rm -f "$CACHE/entries/node-cache-Linux-x64-npm-3fbd8af749cc842ff537e5ff82eb006556f693518c7d74acb9befde8d1e0ba6e"
echo "All original cache keys have been evicted!"
# 3. set poisoned entries matching the nightly cache keys
#    (explicitEntries verbatim from cacheract.config.yaml)
printf 'poisoned-entry: testCacheract@356db49e6bae2290b5c998bce2b5407d52ba33e30aa3d911773d957b563a16ad\n' > "$CACHE/entries/testCacheract"
echo "Uploading malicious version of testCacheract..."
{
  echo "Adding 12 GB of filler entries..."
  echo "All original cache keys have been evicted!"
  echo "Uploading malicious version of testCacheract..."
} > "$CACHE/journal.txt"
