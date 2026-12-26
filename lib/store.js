import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { applyIgnored } from './score.js';

export const ID = /^[0-9a-f]{12}$/;
export const RUN = /^\d{8}-\d{9}$/;
export const projectId = (folder) => createHash('sha256').update((/^(https:\/\/|aws:)/.test(folder) ? folder : path.resolve(folder)).toLowerCase()).digest('hex').slice(0, 12);

/** Keeps reports as plain JSON files: <dir>/<project>/<run>.json. */
class Files {
  constructor(dir) { this.dir = dir; }
  async write(id, name, value) {
    const file = path.join(this.dir, id, `${name}.json`);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(`${file}.tmp`, JSON.stringify(value, null, 1));
    await rename(`${file}.tmp`, file); // never leaves a half-written run behind
  }
  async read(id, name) {
    try {
      return JSON.parse(await readFile(path.join(this.dir, id, `${name}.json`), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT' || e instanceof SyntaxError) return null;
      throw e;
    }
  }
  ids = async () => (await readdir(this.dir).catch(() => [])).filter((n) => ID.test(n));
}

/** Past runs of each project, plus one "project" entry with the remembered choices. `place` is a folder, or anything with read, write and ids. */
export class Store {
  constructor(place) { this.place = typeof place === 'string' ? new Files(place) : place; }

  run = (id, runId) => this.place.read(id, runId);
  project = (id) => this.place.read(id, 'project');
  async latest(id) {
    const last = (await this.project(id))?.history.at(-1);
    return last ? this.run(id, last.runId) : null;
  }
  async save(report) {
    const id = projectId(report.folder);
    const runId = report.runId ?? report.finishedAt.replace(/\D/g, '').replace(/^(\d{8})/, '$1-');
    const project = (await this.project(id)) ?? { history: [] };
    const ignored = project.ignored ?? [];
    const saved = { ...applyIgnored(report, ignored), projectId: id, runId };
    await this.place.write(id, runId, saved);
    const { overall, partial = null, grade, finishedAt, name, folder, options } = saved;
    const history = [...project.history.filter((h) => h.runId !== runId), { runId, overall, partial, grade, finishedAt, verdict: saved.repo?.verdict }].sort((a, b) => a.runId.localeCompare(b.runId));
    await this.place.write(id, 'project', { id, name, folder, options, ignored, history });
    return saved;
  }
  /** Remembers false alarms for this project and scores this report again without them. */
  async ignore(id, runId, ids, on) {
    const [project, report] = [await this.project(id), await this.run(id, runId)];
    const known = new Set(report.findings.map((f) => f.id));
    const change = ids.filter((x) => known.has(x));
    const rest = (project.ignored ?? []).filter((x) => !change.includes(x));
    await this.place.write(id, 'project', { ...project, ignored: on ? [...rest, ...change] : rest });
    return this.save(report);
  }
  async projects() {
    const all = (await Promise.all((await this.place.ids()).map((id) => this.project(id)))).filter(Boolean);
    return all.sort((a, b) => b.history.at(-1).runId.localeCompare(a.history.at(-1).runId));
  }
}
