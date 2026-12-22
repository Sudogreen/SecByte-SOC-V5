import "@fontsource-variable/inter";
import "./globals.css";
export const metadata = {
  title: "SecByte SOC · Operations",
  description: "Security and infrastructure monitoring",
};
export default function Root({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
