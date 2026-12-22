const TURN = { right: 0, down: 90, left: 180, up: 270 };

export function Arrow({ to = "right" }: { to?: keyof typeof TURN }) {
  return (
    <svg class="icon" viewBox="0 0 16 16" aria-hidden="true" style={`transform:rotate(${TURN[to]}deg)`}>
      <path d="M3 8h10M9 4l4 4-4 4" class="vd-stroke" />
    </svg>
  );
}

export function Cross() {
  return (
    <svg class="icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d="M4 4l8 8M12 4l-8 8" class="vd-stroke" />
    </svg>
  );
}
