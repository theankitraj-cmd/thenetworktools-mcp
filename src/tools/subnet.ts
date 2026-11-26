export function calculateSubnet(cidrInput: string) {
  const match = String(cidrInput || '').trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
  if (!match) {
    throw new Error('Invalid CIDR format. Expected format like "192.168.1.0/24"');
  }

  const ipStr = match[1];
  const prefix = parseInt(match[2], 10);

  if (prefix < 0 || prefix > 32) {
    throw new Error('Prefix must be between 0 and 32');
  }

  const ipParts = ipStr.split('.').map(Number);
  for (const part of ipParts) {
    if (part < 0 || part > 255) {
      throw new Error(`Invalid IP octet: ${part}`);
    }
  }

  const ipNum = (ipParts[0] << 24) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3];
  const maskNum = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const wildcardNum = (~maskNum) >>> 0;
  const netNum = (ipNum & maskNum) >>> 0;
  const broadcastNum = (netNum | wildcardNum) >>> 0;

  const numToIp = (n: number) => [
    (n >>> 24) & 255,
    (n >>> 16) & 255,
    (n >>> 8) & 255,
    n & 255
  ].join('.');

  const totalHosts = prefix === 32 ? 1 : prefix === 31 ? 2 : Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? totalHosts : Math.max(0, totalHosts - 2);

  const firstHost = prefix >= 31 ? numToIp(netNum) : numToIp(netNum + 1);
  const lastHost = prefix >= 31 ? numToIp(broadcastNum) : numToIp(broadcastNum - 1);

  let ipClass = 'Unknown';
  const firstOctet = ipParts[0];
  if (firstOctet >= 1 && firstOctet <= 126) ipClass = 'A';
  else if (firstOctet >= 128 && firstOctet <= 191) ipClass = 'B';
  else if (firstOctet >= 192 && firstOctet <= 223) ipClass = 'C';
  else if (firstOctet >= 224 && firstOctet <= 239) ipClass = 'D (Multicast)';
  else if (firstOctet >= 240 && firstOctet <= 255) ipClass = 'E (Experimental)';

  return {
    cidr: `${ipStr}/${prefix}`,
    ipClass,
    networkAddress: numToIp(netNum),
    broadcastAddress: numToIp(broadcastNum),
    netmask: numToIp(maskNum),
    wildcardMask: numToIp(wildcardNum),
    firstUsableHost: firstHost,
    lastUsableHost: lastHost,
    totalUsableHosts: usableHosts,
    totalAddresses: totalHosts
  };
}
