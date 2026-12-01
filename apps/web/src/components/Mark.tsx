/** The Cutaway mark: a dashed lattice line above a solid lime hash line, a coin between them. */
export function Mark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" aria-hidden="true">
      <path d="M2 6 Q10 11 18 6" fill="none" stroke="#ecebe2" strokeWidth="1.3" strokeDasharray="1.6 2" />
      <path d="M3 12 Q10 17 17 12" fill="none" stroke="#c6f03a" strokeWidth="1.5" />
      <circle cx="10" cy="9.6" r="1.6" fill="#ecebe2" />
    </svg>
  );
}
