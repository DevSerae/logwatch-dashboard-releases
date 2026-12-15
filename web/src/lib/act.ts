import { api, type FormBody, type Reply } from '../api';
import { toast } from '../addons/host';
import { store } from '../store';

/** Run a board action (form POST answering {ok, msg}), toast the answer and refresh the board. Returns the reply, or
 *  null when it failed (the error is already toasted). */
export async function act(url: string, body: FormBody = {}, opts: { quiet?: boolean; reload?: boolean } = {}): Promise<Reply | null> {
  try {
    const r = await api.form<Reply>(url, body);
    if (r?.msg && !opts.quiet) toast(r.msg, 'success');
    if (opts.reload !== false) void store.loadBoard();
    return r;
  } catch (e) {
    toast((e as Error).message || 'That did not work', 'error');
    return null;
  }
}

/** Same for JSON endpoints. */
export async function actJson<T = Reply>(method: 'post' | 'put' | 'patch' | 'del', url: string, body?: unknown, opts: { quiet?: boolean; reload?: boolean } = {}): Promise<T | null> {
  try {
    const r = await (method === 'del' ? api.del<T>(url) : api[method]<T>(url, body));
    const msg = (r as { msg?: string } | null)?.msg;
    if (msg && !opts.quiet) toast(msg, 'success');
    if (opts.reload !== false) void store.loadBoard();
    return r;
  } catch (e) {
    toast((e as Error).message || 'That did not work', 'error');
    return null;
  }
}
