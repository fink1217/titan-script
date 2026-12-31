/**
 * 密碼頁：在瀏覽器裡用密碼解開 data.bin，再把整個網站放進這一頁。
 * 密碼不會送到任何地方。檔案格式與 工具/publish_site.mjs 相同，要改就兩邊一起改。
 */
const ITERATIONS = 1_000_000;
const SAVED = "titan-script-password"; // 只存在這個分頁，重新整理時不用再輸入

const $ = id => document.getElementById(id);

// 一開頁就先下載，輸入密碼的時間剛好拿來等
const encrypted = fetch("data.bin").then(response => {
  if (!response.ok) throw new Error(`data.bin 下載失敗（${response.status}）`);
  return response.arrayBuffer();
});
encrypted.catch(() => {}); // 錯誤在 enter() 顯示

/** 解密並解壓縮，回傳「路徑 → {type, bytes}」；密碼錯誤時丟出 OperationError。 */
async function decrypt(password) {
  const data = await encrypted;
  const secret = new TextEncoder().encode(password.normalize("NFKC").trim());
  const material = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: data.slice(0, 16), iterations: ITERATIONS },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const zipped = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(16, 28) }, key, data.slice(28));
  const stream = new Blob([zipped]).stream().pipeThrough(new DecompressionStream("gzip"));
  return unpack(await new Response(stream).arrayBuffer());
}

/** 格式：4 位元組目錄長度、JSON 目錄、所有檔案依序相接。 */
function unpack(buffer) {
  const listLength = new DataView(buffer).getUint32(0);
  const list = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer, 4, listLength)));
  let offset = 4 + listLength;
  return new Map(list.map(({ path, type, size }) => {
    const bytes = new Uint8Array(buffer, offset, size);
    offset += size;
    return [path, { type, bytes }];
  }));
}

/** 把每個檔案變成 blob 網址；css 與 js 裡引用到的檔名，一併換成對應的 blob 網址。 */
function createUrls(files) {
  const urls = {};
  const urlOf = path => urls[path] ??= build(path);
  const build = path => {
    const { type, bytes } = files.get(path);
    const content = /javascript|css/.test(type) ? link(path, new TextDecoder().decode(bytes)) : bytes;
    return URL.createObjectURL(new Blob([content], { type }));
  };
  const link = (path, source) => {
    const folder = path.slice(0, path.lastIndexOf("/") + 1);
    for (const other of files.keys()) {
      if (other === path || !other.startsWith(folder)) continue;
      const name = other.slice(folder.length);
      for (const quoted of [`"${name}"`, `"./${name}"`]) {
        if (source.includes(quoted)) source = source.replaceAll(quoted, `"${urlOf(other)}"`);
      }
    }
    return source;
  };
  for (const path of files.keys()) urlOf(path);
  return urls;
}

/** 用解開的網站換掉密碼頁；網址不變，所以分享連結後面的設定仍然有效。 */
function show(files) {
  const urls = createUrls(files);
  globalThis.siteFiles = urls; // engine.js 依檔名找字體時使用
  const page = new DOMParser().parseFromString(new TextDecoder().decode(files.get("index.html").bytes), "text/html");
  for (const attribute of ["href", "src"]) {
    for (const element of page.querySelectorAll(`[${attribute}]`)) {
      const path = element.getAttribute(attribute);
      if (!urls[path]) continue;
      element.setAttribute(attribute, urls[path]);
      if (element.hasAttribute("download")) element.setAttribute("download", path.split("/").pop());
    }
  }
  page.querySelectorAll("script").forEach(script => script.remove()); // 解析出來的 script 不會執行，下面重新加入
  document.head.replaceWith(page.head);
  document.body.replaceWith(page.body);
  document.head.append(Object.assign(document.createElement("script"), { type: "module", src: urls["app.js"] }));
}

async function enter(password) {
  $("enter").disabled = true;
  $("message").textContent = "正在打開…";
  try {
    const files = await decrypt(password);
    sessionStorage.setItem(SAVED, password);
    show(files);
  } catch (error) {
    sessionStorage.removeItem(SAVED);
    $("enter").disabled = false;
    $("message").textContent = error.name === "OperationError"
      ? "密碼不對，再試一次。"
      : "網站打不開。請確認網路後重新整理，或換新版瀏覽器。";
    $("password").select();
  }
}

$("gate").addEventListener("submit", event => {
  event.preventDefault();
  enter($("password").value);
});

const saved = sessionStorage.getItem(SAVED);
if (saved) enter(saved);
