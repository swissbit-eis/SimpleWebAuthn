import {
  COSEALG,
  COSEKEYS,
  COSEKTY,
  type COSEPublicKeyAKP,
  isCOSEAlg,
} from '../../cose.ts';
import { isoBase64URL } from '../index.ts';
import { getWebCrypto } from './getWebCrypto.ts';
import { importKey } from './importKey.ts';
import { mapCoseAlgToWebCryptoKeyAlgName } from './mapCoseAlgToWebCryptoKeyAlgName.ts';
import type { Uint8Array_ } from '../../../types/index.ts';

const supportedAKPAlgs = [COSEALG.MLDSA44, COSEALG.MLDSA65, COSEALG.MLDSA87];

export async function verifyAKP(opts: {
  cosePublicKey: COSEPublicKeyAKP;
  signature: Uint8Array_;
  data: Uint8Array_;
}): Promise<boolean> {
  const { cosePublicKey, signature, data } = opts;

  const WebCrypto = await getWebCrypto();

  const kty = cosePublicKey.get(COSEKEYS.kty);
  const alg = cosePublicKey.get(COSEKEYS.alg);
  const pub = cosePublicKey.get(COSEKEYS.pub);

  if (kty !== COSEKTY.AKP) {
    throw new Error(`Unexpected COSE kty value of ${kty} (AKP)`);
  }

  if (!alg) {
    throw new Error('Public key was missing alg (AKP)');
  }

  if (!isCOSEAlg(alg)) {
    throw new Error(`Public key had invalid alg ${alg} (AKP)`);
  }

  if (supportedAKPAlgs.indexOf(alg) < 0) {
    throw new Error(
      `Unexpected COSE alg value of ${alg} (AKP) -- supported values: ${supportedAKPAlgs.join(', ')}`,
    );
  }

  if (!pub) {
    throw new Error('Public key was missing pub (AKP)');
  }

  const name = mapCoseAlgToWebCryptoKeyAlgName(alg);

  const keyData = {
    kty: 'AKP',
    alg: name,
    pub: isoBase64URL.fromBuffer(pub),
    ext: false,
  };

  const keyAlgorithm = { name };
  const key = await importKey({
    keyData,
    algorithm: keyAlgorithm,
  });

  const verifyAlgorithm = { name };

  return WebCrypto.subtle.verify(verifyAlgorithm, key, signature, data);
}
