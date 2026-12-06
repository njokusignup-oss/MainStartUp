/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static HTML export: deployable to GitHub Pages, Netlify, S3, any CDN.
  output: 'export',
  trailingSlash: true,
  // Set by the GitHub Pages workflow (e.g. "/MainStartUp"); empty for a custom domain or local dev.
  basePath: process.env.NEXT_PUBLIC_BASE_PATH || '',
  images: { unoptimized: true },
};
export default nextConfig;
