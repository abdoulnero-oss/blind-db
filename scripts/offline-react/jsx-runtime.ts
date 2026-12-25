import { Fragment, createElement } from "./index.js";

export { Fragment };

export function jsx(
  type: Parameters<typeof createElement>[0],
  props: Record<string, unknown> | null,
  key?: string | number,
) {
  const { children, ...rest } = props ?? {};
  const finalProps = key !== undefined ? { ...rest, key } : rest;
  if (children === undefined) {
    return createElement(type, finalProps);
  }
  return Array.isArray(children)
    ? createElement(type, finalProps, ...children)
    : createElement(type, finalProps, children);
}

export const jsxs = jsx;
export const jsxDEV = jsx;
