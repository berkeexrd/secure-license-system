export function BrandLogo({ className = 'h-4 w-4' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      {/* Minimal geometric architectural monogram (precision frame + inner key bar) */}
      <path
        d="M4.5 7.25L12 3L19.5 7.25V16.75L12 21L4.5 16.75V7.25Z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="miter"
      />
      <path
        d="M12 7.25L16 9.55V14.45L12 16.75L8 14.45V9.55L12 7.25Z"
        fill="currentColor"
        fillOpacity="0.16"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="miter"
      />
      <rect x="10.75" y="10.75" width="2.5" height="2.5" fill="currentColor" />
    </svg>
  );
}
