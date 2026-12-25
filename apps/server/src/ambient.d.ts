declare module "express" {
  import type { IncomingMessage, Server, ServerResponse } from "node:http";

  export interface Request extends IncomingMessage {
    body: unknown;
    params: Record<string, string | undefined>;
    query: Record<string, string | string[] | undefined>;
    path: string;
  }

  export interface Response extends ServerResponse {
    status(code: number): this;
    json(payload: unknown): this;
    send(body?: string | Buffer): this;
    sendFile(filePath: string): void;
    setHeader(name: string, value: number | string | readonly string[]): this;
  }

  export type NextFunction = (err?: unknown) => void;
  export type RequestHandler = (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => unknown;

  export interface ExpressApp {
    use(handler: RequestHandler): this;
    use(path: string, handler: RequestHandler): this;
    get(path: string, handler: RequestHandler): this;
    post(path: string, handler: RequestHandler): this;
    delete(path: string, handler: RequestHandler): this;
    listen(port: number, host: string, callback?: () => void): Server;
    listen(port: number, callback?: () => void): Server;
  }

  function express(): ExpressApp;
  namespace express {
    function json(options?: { limit?: string }): RequestHandler;
    function static(root: string): RequestHandler;
  }
  export default express;
}

declare module "cors" {
  import type { RequestHandler } from "express";
  function cors(options?: { origin?: string | boolean }): RequestHandler;
  export default cors;
}

declare module "node:sqlite" {
  export interface StatementSync {
    run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
    get(...params: unknown[]): Record<string, unknown> | undefined;
    all(...params: unknown[]): Array<Record<string, unknown>>;
  }

  export class DatabaseSync {
    constructor(location: string);
    exec(sql: string): void;
    prepare(sql: string): StatementSync;
    close(): void;
  }
}
