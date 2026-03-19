export const handler = async (event: any): Promise<any> => {
  const path = event.rawPath || '/';
  const headers = event.headers || {};
  const queryString = event.rawQueryString || '';

  const sortedHeaders = Object.fromEntries(
    Object.entries(headers).sort(([a], [b]) => a.localeCompare(b))
  );

    const wafHeaders = Object.fromEntries(
    Object.entries(sortedHeaders).filter(([key]) =>
      key.startsWith('x-amzn-waf-')
    )
  );



  const body = {
    wafHeaders: wafHeaders,
    headers: sortedHeaders,
    path,
    queryString,
    timestamp: new Date().toISOString(),
  };

  return {
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body, null, 2),
  };
};
