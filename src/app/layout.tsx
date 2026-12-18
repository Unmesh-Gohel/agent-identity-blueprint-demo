import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Agent Identity Blueprint Demo",
  description:
    "A working demo of the four questions of the Blueprint for the Secure Agentic Enterprise: where are my agents, what can they do, what are they doing, and how do I respond.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
