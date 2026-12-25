// Lightweight React 18-compatible VDOM & Hooks runtime used ONLY when bundling
// offline without `node_modules/react` installed. When `npm install` is run with
// internet access, Vite uses official `react` and `react-dom` from `node_modules`.

type Props = Record<string, unknown> & { children?: unknown[] };

interface VNode {
  type: string | ((props: Props) => VNode | null) | symbol;
  props: Props;
  key: string | number | null;
}

const FRAGMENT_SYMBOL = Symbol.for("react.fragment");
const STRICT_MODE_SYMBOL = Symbol.for("react.strict_mode");
const SVG_TAGS = new Set(["svg", "path", "rect", "circle", "line", "polyline", "polygon", "ellipse", "g"]);
const SVG_ATTR_MAP: Record<string, string> = {
  strokeWidth: "stroke-width",
  strokeLinecap: "stroke-linecap",
  strokeLinejoin: "stroke-linejoin",
};

function flattenChildren(raw: unknown[], out: Array<VNode | string> = []): Array<VNode | string> {
  for (const item of raw) {
    if (item === null || item === undefined || typeof item === "boolean") {
      continue;
    }
    if (Array.isArray(item)) {
      flattenChildren(item, out);
    } else if (typeof item === "string" || typeof item === "number") {
      out.push(String(item));
    } else {
      out.push(item as VNode);
    }
  }
  return out;
}

export function createElement(
  type: VNode["type"],
  rawProps: Record<string, unknown> | null,
  ...rawChildren: unknown[]
): VNode {
  const props: Props = { ...(rawProps ?? {}) };
  const key = props["key"] !== undefined && props["key"] !== null ? (props["key"] as string | number) : null;
  delete props["key"];
  props.children = flattenChildren(rawChildren);
  return { type, props, key };
}

export const Fragment = FRAGMENT_SYMBOL;
export const StrictMode = STRICT_MODE_SYMBOL;

interface HookEntry {
  kind: "state" | "effect" | "memo";
  value?: unknown;
  deps?: readonly unknown[];
  cleanup?: (() => void) | void;
  pendingEffect?: () => (() => void) | void;
}

let activeRoot: {
  container: HTMLElement;
  rootVNode: VNode | null;
  hooks: HookEntry[];
  hookCursor: number;
  scheduled: boolean;
  renderNow: () => void;
} | null = null;

function depsChanged(prev: readonly unknown[] | undefined, next: readonly unknown[] | undefined): boolean {
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i += 1) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

function scheduleRerender(): void {
  if (!activeRoot || activeRoot.scheduled) return;
  activeRoot.scheduled = true;
  queueMicrotask(() => {
    if (!activeRoot) return;
    activeRoot.scheduled = false;
    activeRoot.renderNow();
  });
}

export function useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
  if (!activeRoot) throw new Error("useState called outside component render");
  const root = activeRoot;
  const idx = root.hookCursor++;
  let entry = root.hooks[idx];
  if (!entry) {
    const initVal = typeof initial === "function" ? (initial as () => T)() : initial;
    entry = { kind: "state", value: initVal };
    root.hooks[idx] = entry;
  }
  const setState = (updater: T | ((prev: T) => T)): void => {
    const current = entry!.value as T;
    const nextVal = typeof updater === "function" ? (updater as (prev: T) => T)(current) : updater;
    if (!Object.is(current, nextVal)) {
      entry!.value = nextVal;
      scheduleRerender();
    }
  };
  return [entry.value as T, setState];
}

export function useEffect(effect: () => (() => void) | void, deps?: readonly unknown[]): void {
  if (!activeRoot) throw new Error("useEffect called outside component render");
  const idx = activeRoot.hookCursor++;
  const prev = activeRoot.hooks[idx];
  if (!prev || depsChanged(prev.deps, deps)) {
    activeRoot.hooks[idx] = {
      kind: "effect",
      deps,
      cleanup: prev?.cleanup,
      pendingEffect: effect,
    };
  }
}

export function useMemo<T>(factory: () => T, deps: readonly unknown[]): T {
  if (!activeRoot) throw new Error("useMemo called outside component render");
  const idx = activeRoot.hookCursor++;
  const prev = activeRoot.hooks[idx];
  if (!prev || depsChanged(prev.deps, deps)) {
    const value = factory();
    activeRoot.hooks[idx] = { kind: "memo", value, deps };
    return value;
  }
  return prev.value as T;
}

function expandVNodes(item: VNode | string): Array<VNode | string> {
  if (typeof item === "string") return [item];
  if (item.type === FRAGMENT_SYMBOL || item.type === STRICT_MODE_SYMBOL) {
    const children = (item.props.children ?? []) as Array<VNode | string>;
    const out: Array<VNode | string> = [];
    for (const ch of children) {
      out.push(...expandVNodes(ch));
    }
    return out;
  }
  if (typeof item.type === "function") {
    const rendered = item.type(item.props);
    return rendered ? expandVNodes(rendered) : [];
  }
  return [item];
}

type ListenerMap = Record<string, EventListener>;
const nodeListeners = new WeakMap<Element, ListenerMap>();
const nodePrevAttrs = new WeakMap<Element, Set<string>>();
const nodeVNodeTag = new WeakMap<Node, string>();

function applyProps(el: Element, props: Props, isSvg: boolean): void {
  let listeners = nodeListeners.get(el);
  if (!listeners) {
    listeners = {};
    nodeListeners.set(el, listeners);
  }

  // Clear stale listeners before attaching current ones
  for (const [evtName, fn] of Object.entries(listeners)) {
    el.removeEventListener(evtName, fn);
    delete listeners[evtName];
  }

  const prevAttrs = nodePrevAttrs.get(el) ?? new Set<string>();
  const nextAttrs = new Set<string>();

  // Reset inline style if omitted
  if (!props["style"] && el instanceof HTMLElement) {
    el.removeAttribute("style");
  }

  for (const [key, val] of Object.entries(props)) {
    if (key === "children") continue;

    if (key.startsWith("on") && typeof val === "function") {
      const rawEvent = key.slice(2).toLowerCase();
      const domEvent =
        rawEvent === "change" && (el.tagName === "INPUT" || el.tagName === "TEXTAREA")
          ? "input"
          : rawEvent;
      const listener = val as EventListener;
      el.addEventListener(domEvent, listener);
      listeners[domEvent] = listener;
      continue;
    }

    if (key === "className") {
      if (val) {
        el.setAttribute("class", String(val));
        nextAttrs.add("class");
      } else {
        el.removeAttribute("class");
      }
      continue;
    }

    if (key === "htmlFor") {
      el.setAttribute("for", String(val ?? ""));
      nextAttrs.add("for");
      continue;
    }

    if (key === "style" && val && typeof val === "object" && el instanceof HTMLElement) {
      el.removeAttribute("style");
      for (const [sKey, sVal] of Object.entries(val as Record<string, string | number>)) {
        (el.style as unknown as Record<string, string>)[sKey] = String(sVal);
      }
      nextAttrs.add("style");
      continue;
    }

    if (key === "value" && (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)) {
      const strVal = String(val ?? "");
      if (el.value !== strVal) {
        el.value = strVal;
      }
      continue;
    }

    if (key === "disabled" || key === "required" || key === "checked") {
      if (val) {
        el.setAttribute(key, "");
        nextAttrs.add(key);
      } else {
        el.removeAttribute(key);
      }
      if (key === "checked" && el instanceof HTMLInputElement) {
        el.checked = Boolean(val);
      }
      continue;
    }

    if (val === false || val === null || val === undefined) {
      el.removeAttribute(key);
      continue;
    }

    const attrName = isSvg ? (SVG_ATTR_MAP[key] ?? key) : key === "colSpan" ? "colspan" : key;
    el.setAttribute(attrName, String(val));
    nextAttrs.add(attrName);
  }

  for (const oldAttr of prevAttrs) {
    if (!nextAttrs.has(oldAttr)) {
      el.removeAttribute(oldAttr);
    }
  }
  nodePrevAttrs.set(el, nextAttrs);
}

function patchChildren(parent: Element, nextItems: Array<VNode | string>, parentIsSvg: boolean): void {
  const expanded: Array<VNode | string> = [];
  for (const item of nextItems) {
    expanded.push(...expandVNodes(item));
  }

  for (let i = 0; i < expanded.length; i += 1) {
    const vItem = expanded[i]!;
    const existing = parent.childNodes[i] ?? null;

    if (typeof vItem === "string") {
      if (existing && existing.nodeType === Node.TEXT_NODE) {
        if (existing.textContent !== vItem) {
          existing.textContent = vItem;
        }
      } else {
        const textNode = document.createTextNode(vItem);
        if (existing) parent.replaceChild(textNode, existing);
        else parent.appendChild(textNode);
      }
      continue;
    }

    const tag = String(vItem.type);
    const isSvg = parentIsSvg || SVG_TAGS.has(tag);

    let domEl: Element;
    if (existing && existing.nodeType === Node.ELEMENT_NODE && nodeVNodeTag.get(existing) === tag) {
      domEl = existing as Element;
    } else {
      domEl = isSvg
        ? document.createElementNS("http://www.w3.org/2000/svg", tag)
        : document.createElement(tag);
      nodeVNodeTag.set(domEl, tag);
      if (existing) parent.replaceChild(domEl, existing);
      else parent.appendChild(domEl);
    }

    applyProps(domEl, vItem.props, isSvg);
    const childList = (vItem.props.children ?? []) as Array<VNode | string>;
    patchChildren(domEl, childList, isSvg);

    // Ensure select value reflects options after children are patched
    if (domEl instanceof HTMLSelectElement && vItem.props["value"] !== undefined) {
      const targetVal = String(vItem.props["value"]);
      if (domEl.value !== targetVal) {
        domEl.value = targetVal;
      }
    }
  }

  while (parent.childNodes.length > expanded.length) {
    parent.removeChild(parent.lastChild!);
  }
}

export function createRoot(container: HTMLElement) {
  return {
    render(vnode: VNode): void {
      activeRoot = {
        container,
        rootVNode: vnode,
        hooks: [],
        hookCursor: 0,
        scheduled: false,
        renderNow(): void {
          if (!activeRoot || !activeRoot.rootVNode) return;
          activeRoot.hookCursor = 0;
          patchChildren(activeRoot.container, [activeRoot.rootVNode], false);

          // Run pending effects asynchronously after DOM commit
          const hooksSnapshot = activeRoot.hooks;
          queueMicrotask(() => {
            for (const h of hooksSnapshot) {
              if (h && h.kind === "effect" && h.pendingEffect) {
                if (typeof h.cleanup === "function") {
                  h.cleanup();
                }
                const fn = h.pendingEffect;
                h.pendingEffect = undefined;
                h.cleanup = fn();
              }
            }
          });
        },
      };
      activeRoot.renderNow();
    },
  };
}

const ReactDefault = {
  createElement,
  Fragment,
  StrictMode,
  useState,
  useEffect,
  useMemo,
};

export default ReactDefault;
