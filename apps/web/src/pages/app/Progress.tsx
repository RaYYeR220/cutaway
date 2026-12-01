import { useElapsed } from "../../components/ui";
import { fmtElapsed } from "../../lib/format";

export type TaskState = "wait" | "run" | "done" | "fail" | "skip";
export interface Task {
  id: string;
  text: string;
  /** typical duration, shown while it runs */
  eta?: string;
  state: TaskState;
  detail?: string;
  startedAt?: number;
}

/** An honest checklist: each line turns on when its work starts and off when it returns. */
export function Progress({ tasks }: { tasks: Task[] }) {
  const running = tasks.find((t) => t.state === "run");
  const elapsed = useElapsed(Boolean(running), running?.startedAt);
  return (
    <ol className="ap-progress" aria-live="polite">
      {tasks
        .filter((t) => t.state !== "skip")
        .map((t) => (
          <li key={t.id} data-state={t.state}>
            <i aria-hidden="true">
              {t.state === "done" && (
                <svg width="10" height="10" viewBox="0 0 12 12">
                  <path d="M2 6.4l2.6 2.6L10 3.4" fill="none" stroke="currentColor" strokeWidth="1.8" />
                </svg>
              )}
              {t.state === "fail" && (
                <svg width="10" height="10" viewBox="0 0 12 12">
                  <path d="M3 3l6 6M9 3l-6 6" fill="none" stroke="currentColor" strokeWidth="1.6" />
                </svg>
              )}
            </i>
            <span className="ap-progress-text">{t.text}</span>
            <span className="ap-progress-meta num">
              {t.state === "run" ? `${fmtElapsed(elapsed)}${t.eta ? ` · usually ${t.eta}` : ""}` : t.detail ?? ""}
            </span>
          </li>
        ))}
    </ol>
  );
}

export function updateTask(tasks: Task[], id: string, patch: Partial<Task>): Task[] {
  return tasks.map((t) => (t.id === id ? { ...t, ...patch, ...(patch.state === "run" ? { startedAt: Date.now() } : {}) } : t));
}
