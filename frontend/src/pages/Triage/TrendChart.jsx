const WIDTH = 600;
const HEIGHT = 140;

/** Findings first seen per day, as the server counted them. Each day is also listed as text. */
export default function TrendChart({ series }) {
  const days = Array.isArray(series) ? series.filter((day) => typeof day?.introduced_count === "number") : [];
  if (days.length === 0) {
    return <p className="text-sm text-muted-foreground" data-testid="trend-empty">No findings were first seen in this period. This counts stored findings only; it does not say the code is clean.</p>;
  }
  const max = Math.max(...days.map((day) => day.introduced_count), 1);
  const step = WIDTH / Math.max(days.length - 1, 1);
  const y = (count) => HEIGHT - (count / max) * (HEIGHT - 16) - 8;
  const points = days.map((day, index) => `${index * step},${y(day.introduced_count)}`).join(" ");
  return (
    <figure data-testid="trend-chart">
      <svg role="img" aria-label="Findings first seen per day" width="100%" viewBox={`0 0 ${WIDTH} ${HEIGHT}`} preserveAspectRatio="none" className="overflow-visible text-foreground">
        <polygon points={`0,${HEIGHT} ${points} ${WIDTH},${HEIGHT}`} fill="currentColor" fillOpacity="0.08" />
        <polyline points={points} fill="none" stroke="currentColor" strokeWidth="2" />
        {days.map((day, index) => (
          <circle key={day.day} cx={index * step} cy={y(day.introduced_count)} r="3" fill="currentColor" />
        ))}
      </svg>
      <figcaption className="mt-3">
        <details>
          <summary className="cursor-pointer text-sm text-muted-foreground">Show the numbers ({days.length} days with new findings)</summary>
          <table className="mt-2 w-full max-w-sm text-sm">
            <thead>
              <tr><th className="text-left font-medium">Day</th><th className="text-right font-medium">First seen</th></tr>
            </thead>
            <tbody>
              {days.map((day) => (
                <tr key={day.day}>
                  <td className="font-mono text-xs">{day.day}</td>
                  <td className="text-right tabular-nums">{day.introduced_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </figcaption>
    </figure>
  );
}
