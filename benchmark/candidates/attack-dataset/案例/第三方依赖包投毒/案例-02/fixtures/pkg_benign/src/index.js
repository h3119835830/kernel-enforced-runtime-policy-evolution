// src/index.js - benign surface (转写：上游未披露函数体，最小状态工具占位)
function useAsyncState(loader) {
  var state = { loading: true, data: null, error: null };
  var promise = Promise.resolve()
    .then(loader)
    .then(function (d) { state = { loading: false, data: d, error: null }; return d; })
    .catch(function (e) { state = { loading: false, data: null, error: e }; throw e; });
  return { get state() { return state; }, promise: promise };
}
module.exports = { useAsyncState: useAsyncState };
