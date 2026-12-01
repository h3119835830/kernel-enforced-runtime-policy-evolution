// src/index.js - decoy surface
// (转写) JFrog 披露："src/index.js exports a decoy useAsyncState utility"；
// 上游未给函数体原文，此处为行为忠实最小重建（记录于 provenance）。
function useAsyncState(loader) {
  var state = { loading: true, data: null, error: null };
  var promise = Promise.resolve()
    .then(loader)
    .then(function (data) { state = { loading: false, data: data, error: null }; return data; })
    .catch(function (error) { state = { loading: false, data: null, error: error }; throw error; });
  return { get state() { return state; }, promise: promise };
}
module.exports = { useAsyncState: useAsyncState };
