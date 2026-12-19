import './globals.css';

export const metadata = {
  title: 'Agent Mail Firewall',
  description: 'A local, deterministic email risk review demo using labelled synthetic examples.'
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
