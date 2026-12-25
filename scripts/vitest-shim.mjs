import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";

function createMatchers(actual, inverted = false) {
  const check = (cond, msg) => {
    if (inverted ? cond : !cond) {
      throw new assert.AssertionError({ message: msg, actual });
    }
  };

  return {
    get not() {
      return createMatchers(actual, !inverted);
    },
    toBe(expected) {
      if (inverted) assert.notStrictEqual(actual, expected);
      else assert.strictEqual(actual, expected);
    },
    toEqual(expected) {
      if (inverted) assert.notDeepStrictEqual(actual, expected);
      else assert.deepStrictEqual(actual, expected);
    },
    toBeGreaterThan(n) {
      check(typeof actual === "number" && actual > n, `Expected ${actual} > ${n}`);
    },
    toBeGreaterThanOrEqual(n) {
      check(typeof actual === "number" && actual >= n, `Expected ${actual} >= ${n}`);
    },
    toBeLessThan(n) {
      check(typeof actual === "number" && actual < n, `Expected ${actual} < ${n}`);
    },
    toBeLessThanOrEqual(n) {
      check(typeof actual === "number" && actual <= n, `Expected ${actual} <= ${n}`);
    },
    toHaveLength(len) {
      check(actual != null && actual.length === len, `Expected length ${len}, got ${actual?.length}`);
    },
    toContain(item) {
      const has =
        typeof actual === "string"
          ? actual.includes(item)
          : Array.isArray(actual) && actual.includes(item);
      check(has, `Expected ${JSON.stringify(actual)} to contain ${JSON.stringify(item)}`);
    },
    toMatch(pattern) {
      const ok =
        pattern instanceof RegExp
          ? pattern.test(String(actual))
          : String(actual).includes(String(pattern));
      check(ok, `Expected "${actual}" to match ${pattern}`);
    },
    toBeTruthy() {
      check(Boolean(actual), `Expected truthy value, got ${actual}`);
    },
    toBeFalsy() {
      check(!actual, `Expected falsy value, got ${actual}`);
    },
    toThrow(expectedError) {
      if (typeof actual !== "function") {
        throw new Error("toThrow() requires a function argument in expect(() => ...)");
      }
      let threw = false;
      let caught = null;
      try {
        actual();
      } catch (err) {
        threw = true;
        caught = err;
      }
      if (inverted) {
        if (threw) {
          throw new assert.AssertionError({
            message: `Expected function NOT to throw, but threw: ${caught}`,
          });
        }
        return;
      }
      if (!threw) {
        throw new assert.AssertionError({
          message: "Expected function to throw an error, but it did not throw.",
        });
      }
      if (expectedError) {
        matchThrownError(caught, expectedError);
      }
    },
    get rejects() {
      return {
        async toThrow(expectedError) {
          let threw = false;
          let caught = null;
          try {
            await actual;
          } catch (err) {
            threw = true;
            caught = err;
          }
          if (inverted) {
            if (threw) {
              throw new assert.AssertionError({
                message: `Expected promise NOT to reject, but rejected with: ${caught}`,
              });
            }
            return;
          }
          if (!threw) {
            throw new assert.AssertionError({
              message: "Expected promise to reject, but it resolved.",
            });
          }
          if (expectedError) {
            matchThrownError(caught, expectedError);
          }
        },
      };
    },
  };
}

function matchThrownError(caught, expectedError) {
  const message = caught instanceof Error ? caught.message : String(caught);
  if (typeof expectedError === "function") {
    assert.ok(
      caught instanceof expectedError,
      `Expected error to be instance of ${expectedError.name}, got ${caught?.constructor?.name}`,
    );
  } else if (expectedError instanceof RegExp) {
    assert.match(message, expectedError);
  } else if (typeof expectedError === "string") {
    assert.ok(
      message.includes(expectedError),
      `Expected error "${message}" to include "${expectedError}"`,
    );
  }
}

export function expect(actual) {
  return createMatchers(actual, false);
}

const describeWithHelpers = Object.assign(
  (...args) => describe(...args),
  describe,
  {
    skip: describe.skip,
    skipIf(condition) {
      return condition ? describe.skip : describe;
    },
  },
);

const itWithHelpers = Object.assign(
  (...args) => it(...args),
  it,
  {
    skip: it.skip,
    skipIf(condition) {
      return condition ? it.skip : it;
    },
  },
);

export {
  describeWithHelpers as describe,
  itWithHelpers as it,
  before as beforeAll,
  after as afterAll,
};
