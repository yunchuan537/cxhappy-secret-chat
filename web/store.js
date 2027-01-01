/**
 * 创想.密聊 · 本地数据库（IndexedDB）
 * 只存本机：身份密钥、联系人公钥、密文消息。
 * 服务端与网关永不保存任何消息或密钥。
 */
window.CXKStore = (() => {
  const DB_NAME = 'cxk_secret_chat_v1';
  let db;

  function open() {
    if (db) return Promise.resolve(db);
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains('kv')) d.createObjectStore('kv', { keyPath: 'k' });
        if (!d.objectStoreNames.contains('contacts')) d.createObjectStore('contacts', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('messages')) {
          const s = d.createObjectStore('messages', { keyPath: 'msgId' });
          s.createIndex('byTs', 'ts');
        }
      };
      req.onsuccess = () => { db = req.result; resolve(db); };
      req.onerror = () => reject(req.error);
    });
  }

  async function tx(store, mode, fn) {
    const d = await open();
    return new Promise((resolve, reject) => {
      const t = d.transaction(store, mode);
      const s = t.objectStore(store);
      let result;
      try { result = fn(s); } catch (e) { reject(e); return; }
      t.oncomplete = () => resolve(result && result.result !== undefined ? result.result : result);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error || new Error('事务中止'));
    });
  }

  const getKV = async (k) => {
    const r = await tx('kv', 'readonly', s => s.get(k));
    return r ? r.v : undefined;
  };
  const setKV = async (k, v) => tx('kv', 'readwrite', s => s.put({ k, v }));
  const delKV = async (k) => tx('kv', 'readwrite', s => s.delete(k));

  const putContact = (c) => tx('contacts', 'readwrite', s => s.put(c));
  const getContact = (id) => tx('contacts', 'readonly', s => s.get(id));
  const allContacts = async () => (await tx('contacts', 'readonly', s => s.getAll())) || [];
  const delContact = (id) => tx('contacts', 'readwrite', s => s.delete(id));

  const putMessage = (m) => tx('messages', 'readwrite', s => s.put(m));
  const allMessages = async () => (await tx('messages', 'readonly', s => s.getAll())) || [];
  const delMessage = (id) => tx('messages', 'readwrite', s => s.delete(id));

  /** 一键销毁：覆写并删除私钥、清空全部本地密文、联系人与群聊数据 */
  async function destroyEverything() {
    const ident = await getKV('identity');
    if (ident && ident.privStore && ident.privStore.rawB64) {
      // 尽量覆写字符串引用对应的存储值，再由 delete 彻底移除
      const size = ident.privStore.rawB64.length;
      await setKV('identity', { ...ident, privStore: { mode: 'destroyed', rawB64: '0'.repeat(size) } });
    }
    // 清空全部 kv（含群聊元数据、群密钥密封副本、待发队列、申请、黑名单、设置），只保留销毁标记
    await tx('kv', 'readwrite', s => s.clear());
    await setKV('destroyed', { at: Date.now(), id: ident ? ident.id : '' });
    await tx('messages', 'readwrite', s => s.clear());
    await tx('contacts', 'readwrite', s => s.clear());
  }

  return {
    open, getKV, setKV, delKV,
    putContact, getContact, allContacts, delContact,
    putMessage, allMessages, delMessage, destroyEverything
  };
})();
