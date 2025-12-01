using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary.ElGamal
{
    public class ElGamal
    {
        /// <summary>
        /// Encryption
        /// </summary>
        /// <param name="alpha"></param>
        /// <param name="q"></param>
        /// <param name="y"></param>
        /// <param name="k"></param>
        /// <returns>list[0] = C1, List[1] = C2</returns>
        public List<long> Encrypt(int q, int alpha, int y, int k, int m)
        {
            // C1 = alpha^k mod q
            long c1 = ModPow(alpha, k, q);
            // C2 = m * y^k mod q
            long c2 = (m * ModPow(y, k, q)) % q;
            return new List<long> { c1, c2 };
        }
        public int Decrypt(int c1, int c2, int x, int q)
        {
            long s = ModPow(c1, x, q);
            // s_inv = modular inverse of s mod q
            long sInv = ModInverse(s, q);
            // m = (c2 * sInv) mod q
            long m = (c2 * sInv) % q;
            return (int)m;
        }
        private long ModPow(long baseVal, long exponent, long modulus)
        {
            if (modulus == 1) return 0;
            long result = 1;
            baseVal %= modulus;
            while (exponent > 0)
            {
                if ((exponent & 1) == 1)
                    result = (result * baseVal) % modulus;
                exponent >>= 1;
                baseVal = (baseVal * baseVal) % modulus;
            }
            return result;
        }

      
        private long ModInverse(long value, long modulus)
        {
            long originalModulus = modulus;
            long previousCoefficient = 0, currentCoefficient = 1;
            if (modulus == 1)
                return 0;

            while (value > 1)
            {
                long quotient = value / modulus;
                long temp = modulus;

                modulus = value % modulus;
                value = temp;
                temp = previousCoefficient;

                previousCoefficient = currentCoefficient - quotient * previousCoefficient;
                currentCoefficient = temp;
            }

            if (currentCoefficient < 0)
                currentCoefficient += originalModulus;

            return currentCoefficient;
        }
    }
}
