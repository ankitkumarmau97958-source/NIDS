# Serves the pre-built bundle (web-ui/dist, built by `npm run build`; tools/lab.py does this).
FROM nginx:alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY dist /usr/share/nginx/html
