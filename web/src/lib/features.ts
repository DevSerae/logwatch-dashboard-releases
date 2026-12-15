import { api } from '../api';
import { toast } from '../addons/host';
import { store } from '../store';
import { confirm, notice } from './confirm';

/** Install one or more modules: the host helper switches them on and restarts the board (about a minute). */
export async function installMods(mods: string[], name: string) {
  const f = store.get().board?.feat;
  const names = mods.map((m) => f?.mods?.[m]?.title || m);
  if (!await confirm({ title: `Install ${name}?`, body: `Switches on ${names.join(', ')} and restarts the board (about a minute). Then its page shows the steps to finish the setup.`, ok: 'Install' })) return;
  try {
    await api.post('/api/features', { op: 'install', mods });
    toast(`Installing ${name}…`, 'info');
    void store.loadBoard();
  } catch (e) {
    await notice('Not installed', (e as Error).message || "Couldn't queue the install");
  }
}
