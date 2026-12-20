/** Pages that later builds will fill in. Says plainly what is coming, so nothing looks broken. */
export function PlaceholderPage({ title, summary, build }: { title: string; summary: string; build: number }) {
  return (
    <div className="page">
      <div className="page-head">
        <h1>{title}</h1>
        <p>{summary}</p>
      </div>
      <div className="panel">
        <p>This page arrives in front-end build {build}. The backend for it is already finished and tested.</p>
      </div>
    </div>
  );
}
