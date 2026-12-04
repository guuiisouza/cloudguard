// Minimal DOM helpers.
//
// Security rule: data from the API (resource names, tags, policies...) can be
// attacker-controlled, so it is only ever inserted as text. This module never
// uses innerHTML; strings passed as children become text nodes.

// XML namespace identifier required by createElementNS (not a network request).
const SVG_NS = "http://www.w3.org/2000/svg";

function apply(node, attrs) {
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.setAttribute("class", value);
    else if (key === "text") node.textContent = String(value);
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else node.setAttribute(key, value === true ? "" : String(value));
  }
}

function append(node, children) {
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

/** Create an HTML element: h("td", { class: "mono" }, "text", otherNode). */
export function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  apply(node, attrs);
  append(node, children);
  return node;
}

/** Create an SVG element. */
export function s(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  apply(node, attrs);
  append(node, children);
  return node;
}

/** Remove every child of a node. */
export function clear(node) {
  node.replaceChildren();
  return node;
}

/** Shorthand for document.getElementById that fails loudly. */
export function byId(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node;
}

/** Format an integer with thousands separators. */
export function formatCount(value) {
  return Number(value ?? 0).toLocaleString("en-US");
}

/** True only for http(s) URLs; anything else (e.g. "javascript:") must not become a link. */
export function isWebUrl(value) {
  try {
    return ["http:", "https:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

/** A link to an external page, or plain text if the URL is not http(s). */
export function externalLink(url, title) {
  return isWebUrl(url)
    ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, title)
    : `${title} (${url})`;
}
