import { useEffect, useState } from "react";

type Todo = { id: number; title: string; done: boolean };

export function App() {
  const [todos, setTodos] = useState<Todo[]>([]);
  const [query, setQuery] = useState("");

  useEffect(() => {
    fetch("/api/todos")
      .then((r) => r.json())
      .then(setTodos);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT") {
        e.preventDefault();
        document.getElementById("search")?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const visible = todos.filter((t) => t.title.toLowerCase().includes(query.toLowerCase()));
  return (
    <main>
      <input id="search" value={query} onChange={(e) => setQuery(e.target.value)} />
      <ul>{visible.map((t) => <li key={t.id}>{t.title}</li>)}</ul>
    </main>
  );
}
