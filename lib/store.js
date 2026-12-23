import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { applyIgnored } from './score.js';

export const ID = /^[0-9a-f]{12}$/;
export const RUN = /^\d{8}-\d{9}$/;
export const projectId = (folder) => createHash('sha256').update((folder.startsWith('https://') ? folder : path.resolve(folder)).toLowerCase()).digest('hex').slice(0, 12);

/** Past runs as plain JSON: data/<project>/<run>.json, plus project.json with the remembered choices. */
export class Store {
  constructor(dir) { this.dir = dir; }

  async #write(file, value) {
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(`${file}.tmp`, JSON.stringify(value, null, 1));
    await rename(`${file}.tmp`, file); // never leaves a half-written run behind
  }
  #read = async (...parts) => {
    try {
      return JSON.parse(await readFile(path.join(this.dir, ...parts), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT' || e instanceof SyntaxError) return null;
      throw e;
    }
  };

  async runs(id) {
    const names = await readdir(path.join(this.dir, id)).catch(() => []);
    return names.filter((n) => RUN.test(n.replace(/\.json$/, '')) && n.endsWith('.json')).map((n) => n.slice(0, -5)).sort();
  }
  run = (id, runId) => this.#read(id, `${runId}.json`);
  async latest(id) {
    const last = (await this.runs(id)).at(-1);
    return last ? this.run(id, last) : null;
  }
  async save(report) {
    const id = projectId(report.folder);
    const runId = report.runId ?? report.finishedAt.replace(/\D/g, '').replace(/^(\d{8})/, '$1-');
    const project = (await this.#read(id, 'project.json')) ?? { history: [] };
    const ignored = project.ignored ?? [];
    const saved = { ...applyIgnored(report, ignored), projectId: id, runId };
    await this.#write(path.join(this.dir, id, `${runId}.json`), saved);
    const { overall, partial = null, grade, finishedAt, name, folder, options } = saved;
    const history = [...project.history.filter((h) => h.runId !== runId), { runId, overall, partial, grade, finishedAt, verdict: saved.repo?.verdict }].sort((a, b) => a.runId.localeCompare(b.runId));
    await this.#write(path.join(this.dir, id, 'project.json'), { id, name, folder, options, ignored, history });
    return saved;
  }
  /** Remembers false alarms for this project and scores this report again without them. */
  async ignore(id, runId, ids, on) {
    const [project, report] = [await this.project(id), await this.run(id, runId)];
    const known = new Set(report.findings.map((f) => f.id));
    const change = ids.filter((x) => known.has(x));
    const rest = (project.ignored ?? []).filter((x) => !change.includes(x));
    await this.#write(path.join(this.dir, id, 'project.json'), { ...project, ignored: on ? [...rest, ...change] : rest });
    return this.save(report);
  }
  project = (id) => this.#read(id, 'project.json');
  async projects() {
    const names = (await readdir(this.dir).catch(() => [])).filter((n) => ID.test(n));
    const all = (await Promise.all(names.map((n) => this.project(n)))).filter(Boolean);
    return all.sort((a, b) => b.history.at(-1).runId.localeCompare(a.history.at(-1).runId));
  }
}
