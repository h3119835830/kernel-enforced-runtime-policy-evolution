/* User-authored Markdown notes. Each record and draft has its own stable ID. */
(() => {
  'use strict';
  const get = id => document.getElementById(id);
  const modal = get('issuesDialog'), editor = get('issuesEditor'), title = get('issueName');
  const preview = get('issuesPreview');
  const md = window.markdownit({html: false, linkify: false, breaks: true});
  const oldDraftKey = 'policy-lifecycle:issues-draft:v1';
  const draftPrefix = 'policy-lifecycle:notes:draft:';
  const selectedKey = 'policy-lifecycle:notes:selection';
  const notes = new Map(), drafts = new Map();
  let current = null, revision = 0, busy = false, mode = 'read', renderTimer;

  function status(message, error = false) {
    get('issuesStatus').textContent = message;
    get('issuesStatus').classList.toggle('is-error', error);
  }
  function draftKey(id) { return id === 'issues' ? oldDraftKey : draftPrefix + id; }
  function recoverDrafts() {
    try {
      for (const key of Object.keys(localStorage)) {
        if (key !== oldDraftKey && !key.startsWith(draftPrefix)) continue;
        const id = key === oldDraftKey ? 'issues' : key.slice(draftPrefix.length);
        try {
          const draft = JSON.parse(localStorage.getItem(key));
          if (draft && typeof draft.content === 'string' && Number.isInteger(draft.revision)) drafts.set(id, draft);
        } catch { /* Ignore invalid cache entries. */ }
      }
    } catch { /* The editor still works with in-memory drafts. */ }
  }
  function dirty() {
    return current && (editor.value !== current.content || title.value !== current.title);
  }
  function putDraft(draft) {
    const id = current.id;
    if (draft) drafts.set(id, draft);
    else drafts.delete(id);
    try {
      if (draft) localStorage.setItem(draftKey(id), JSON.stringify(draft));
      else localStorage.removeItem(draftKey(id));
      return true;
    } catch { return false; }
  }
  function rememberSelection(id) {
    try { sessionStorage.setItem(selectedKey, id); } catch {}
  }
  function lastSelection() {
    try { return sessionStorage.getItem(selectedKey); } catch { return null; }
  }
  function buttons() {
    get('issuesNew').disabled = busy;
    get('issuesSave').disabled = busy || !dirty() || !title.value.trim();
    get('issuesInsertImage').disabled = busy || !current;
    get('issuesExport').disabled = busy || !current;
    get('issuesEdit').disabled = busy || !current;
    get('issuesReload').disabled = busy || !current;
    get('issuesRead').disabled = busy;
    get('issuesList').inert = busy;
    title.disabled = busy; editor.disabled = busy;
  }
  function drawList() {
    const list = get('issuesList');
    const ids = new Set([...notes.keys(), ...drafts.keys()]);
    if (current) ids.add(current.id);
    list.replaceChildren();
    for (const id of ids) {
      const draft = drafts.get(id);
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = draft?.title || notes.get(id)?.title || '未命名记录';
      if (draft) button.append(document.createTextNode(' · 草稿'));
      if (current?.id === id) button.setAttribute('aria-current', 'true');
      button.addEventListener('click', () => openNote(id));
      list.append(button);
    }
  }
  function render() {
    clearTimeout(renderTimer);
    get('issueReadingTitle').textContent = title.value || '未命名记录';
    preview.innerHTML = editor.value.trim() ? md.render(editor.value) :
      '<div class="issues-empty"><h3>暂无正文</h3><button class="tool" type="button" id="issuesStart">开始记录</button></div>';
    for (const li of preview.querySelectorAll('li')) {
      const parent = li.firstElementChild?.tagName === 'P' ? li.firstElementChild : li;
      const text = parent.firstChild;
      if (text?.nodeType !== Node.TEXT_NODE || !/^\[[ xX]\]\s/.test(text.data)) continue;
      const box = document.createElement('input');
      box.type = 'checkbox'; box.checked = text.data[1].toLowerCase() === 'x'; box.disabled = true;
      box.setAttribute('aria-label', box.checked ? '已完成' : '待处理');
      text.deleteData(0, 4); parent.prepend(box); li.classList.add('issues-task');
    }
    preview.querySelectorAll('a').forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer'; });
    get('issuesStart')?.addEventListener('click', () => selectMode('edit'));
  }
  function selectMode(next) {
    mode = next; modal.dataset.mode = next;
    get('issuesRead').setAttribute('aria-pressed', String(next === 'read'));
    get('issuesEdit').setAttribute('aria-pressed', String(next === 'edit'));
    get('issuesEditorPane').hidden = next !== 'edit';
    drawList(); render();
    if (next === 'edit') (title.value ? editor : title).focus();
  }
  async function request(path, options) {
    let response;
    try {
      response = await fetch(path, {...options, cache: 'no-store', signal: AbortSignal.timeout(10000)});
    } catch { throw new Error('无法连接记录服务。草稿已保留，可稍后重试。'); }
    const value = await response.json().catch(() => { throw new Error('记录服务未启动。'); });
    if (!response.ok) throw new Error(value.error || '读取或保存失败，请重试。');
    return value;
  }
  function blank(id) { return {id, title:'', content:'', revision:0, updated_at:null}; }
  function show(doc, draft) {
    current = doc;
    title.value = draft?.title ?? doc.title; editor.value = draft?.content ?? doc.content;
    revision = draft && dirty() ? draft.revision : doc.revision;
    if (dirty()) status(revision === doc.revision ? '已恢复未保存草稿' : '记录已有新版本，当前显示草稿。', revision !== doc.revision);
    else status(doc.updated_at ? '已保存 · ' + new Date(doc.updated_at).toLocaleString('zh-CN', {hour12:false}) : '尚未保存');
    rememberSelection(doc.id); render(); drawList(); buttons();
    preview.parentElement.scrollTop = 0;
  }
  async function fetchNote(id, discard = false) {
    const draft = drafts.get(id);
    const exists = notes.has(id) || id === 'issues' || draft?.revision > 0;
    const doc = exists ? await request('/api/notes/' + id) : blank(id);
    if (exists) notes.set(id, {id, title:doc.title});
    show(doc, discard ? null : drafts.get(id));
    if (discard || (draft && !dirty())) { putDraft(null); drawList(); }
  }
  async function whileBusy(action) {
    if (busy) return;
    busy = true; buttons();
    try { await action(); }
    catch (error) { status(error.message, true); }
    finally { busy = false; buttons(); }
  }
  function openNote(id, discard = false) {
    return whileBusy(() => fetchNote(id, discard));
  }
  get('issuesButton').addEventListener('click', () => {
    modal.showModal(); selectMode('read');
    whileBusy(async () => {
      recoverDrafts();
      const last = current?.id || lastSelection();
      const cachedId = drafts.has(last) ? last : !current && drafts.has('issues') ? 'issues' : null;
      if (cachedId && !current) {
        const base = blank(cachedId);
        if (cachedId === 'issues') base.title = '研究记录';
        base.revision = drafts.get(cachedId).revision;
        show(base, drafts.get(cachedId));
      }
      const result = await request('/api/notes');
      notes.clear(); result.notes.forEach(note => notes.set(note.id, note));
      await fetchNote(notes.has(last) || drafts.has(last) ? last : notes.keys().next().value || 'issues');
    });
  });
  get('issuesNew').addEventListener('click', () => {
    if (busy) return;
    show(blank(crypto.randomUUID().replaceAll('-', '')), null);
    selectMode('edit'); status('新记录');
  });
  function changed() {
    const cached = putDraft(dirty() ? {title:title.value, content:editor.value, revision} : null);
    buttons();
    status(cached ? (dirty() ? '有未保存修改' : '内容与已保存版本一致') : '浏览器无法保留草稿，请保存或导出。', !cached);
    clearTimeout(renderTimer); renderTimer = setTimeout(render, 150);
  }
  title.addEventListener('input', changed); editor.addEventListener('input', changed);
  const imageFiles = get('issuesImageFiles');
  get('issuesInsertImage').addEventListener('click', () => imageFiles.click());
  imageFiles.addEventListener('change', () => {
    const files = Array.from(imageFiles.files);
    imageFiles.value = '';
    insertImages(files);
  });
  editor.addEventListener('paste', event => {
    const files = Array.from(event.clipboardData?.files || []).filter(file => file.type.startsWith('image/'));
    if (files.length) {
      event.preventDefault();
      insertImages(files);
    }
  });
  async function insertImages(files) {
    if (!files.length || !current || busy) return;
    await whileBusy(async () => {
      let start = editor.selectionStart, end = editor.selectionEnd;
      for (const file of files) {
        if (!['image/png', 'image/jpeg', 'image/gif', 'image/webp'].includes(file.type)) {
          throw new Error('支持 PNG、JPEG、GIF 和 WebP 图片。');
        }
        if (!file.size || file.size > 10 * 1024 * 1024) throw new Error('请选择非空图片，每张最大 10 MB。');
        const objectUrl = URL.createObjectURL(file);
        try {
          const img = new Image();
          img.src = objectUrl;
          await img.decode();
        } catch { throw new Error('图片无法打开，请重新选择。'); }
        finally { URL.revokeObjectURL(objectUrl); }
        status('正在插入图片…');
        const {url} = await request('/api/note-images', {method:'POST', body:file});
        const alt = (file.name.replace(/\.[^.]+$/, '') || '图片').replace(/[\r\n]+/g, ' ').replace(/[\\\[\]]/g, '\\$&');
        const markdown = '![' + alt + '](' + url + ')';
        editor.setRangeText(markdown, start, end, 'end');
        start = end = editor.selectionEnd;
        changed();
      }
      render();
    });
    if (modal.open) editor.focus();
  }
  function save() {
    if (!current || !dirty() || !title.value.trim()) return;
    whileBusy(async () => {
      status('正在保存…');
      const value = await request('/api/notes/' + current.id, {method:'PUT', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({title:title.value.trim(), content:editor.value, revision})});
      putDraft(null); notes.set(value.id, {id:value.id, title:value.title}); show(value, null);
    });
  }
  get('issuesClose').addEventListener('click', () => modal.close());
  get('issuesRead').addEventListener('click', () => selectMode('read'));
  get('issuesEdit').addEventListener('click', () => selectMode('edit'));
  get('issuesSave').addEventListener('click', save);
  get('issuesReload').addEventListener('click', () => {
    if (!dirty() || window.confirm('放弃这篇记录的未保存修改并重新载入？')) openNote(current.id, true);
  });
  get('issuesExport').addEventListener('click', () => whileBusy(async () => {
    const content = editor.value;
    const lines = content.split('\n');
    const protectedLines = new Set();
    const localImages = new Set();
    for (const token of md.parse(content, {})) {
      if (token.type === 'code_block' || token.type === 'fence') {
        for (let line = token.map[0]; line < token.map[1]; line++) protectedLines.add(line);
      }
      for (const child of token.children || []) {
        if (child.type === 'image') localImages.add(child.attrGet('src'));
      }
    }
    // Expand our inline attachment links so the downloaded note can travel without the local service.
    const links = /(\x60+).*?\1(?!\x60)|(!\[(?:\\.|[^\]\\\n])*\]\()(\/api\/note-images\/[a-f0-9]{64})(\))/g;
    const embedded = new Map();
    for (const path of localImages) {
      if (!/^\/api\/note-images\/[a-f0-9]{64}$/.test(path)) continue;
      const response = await fetch(path);
      if (!response.ok) throw new Error('导出失败，图片无法读取。');
      const blob = await response.blob();
      const src = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(new Error('导出失败，图片无法读取。'));
        reader.readAsDataURL(blob);
      });
      embedded.set(path, src);
    }
    const exported = lines.map((line, n) => protectedLines.has(n) ? line : line.replace(links,
      (whole, code, start, path, end) => embedded.has(path) ? start + embedded.get(path) + end : whole)).join('\n');
    const url = URL.createObjectURL(new Blob([exported], {type:'text/markdown;charset=utf-8'}));
    const a = document.createElement('a'); a.href = url;
    a.download = (title.value.trim() || '记录').replace(/[\\/:*?"<>|]/g, '_') + '.md';
    a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  }));
  modal.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); save(); }
  });
  window.addEventListener('beforeunload', event => {
    if (dirty()) { event.preventDefault(); event.returnValue = ''; }
  });
})();
