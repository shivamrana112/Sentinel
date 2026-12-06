// Thin client for the Sentinel API bridge. Every call reaches the C++ engine.

export class ApiError extends Error {}

export interface ApiReply<T> {
  ok: boolean;
  result: T;
  error?: string;
  micros?: number;
}

let lastMicros = 0;
export const engineTiming = () => lastMicros;

export async function call<T = unknown>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/${cmd}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(args),
    });
  } catch {
    throw new ApiError('Cannot reach the Sentinel API. Start it with "npm start" in the server folder.');
  }
  let body: ApiReply<T>;
  try {
    body = await res.json();
  } catch {
    throw new ApiError(`The API answered ${res.status} without JSON. Is the API bridge running on port 8787?`);
  }
  if (!body.ok) throw new ApiError(body.error || `Request '${cmd}' failed`);
  lastMicros = body.micros ?? 0;
  return body.result;
}
