using SecurityLibrary.AES;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary.RSA
{
    public class RSA
    {
        public int Encrypt(int p, int q, int M, int e)
        {
            int n = p * q;
            int cipher = 1;

            for (int i = 0; i < e; i++)
                cipher = (cipher * M) % n;
            
            return cipher;
        }

        public int Decrypt(int p, int q, int C, int e)
        {
            int n = p * q;
            int euler = (p - 1) * (q - 1);
            int d = new ExtendedEuclid().GetMultiplicativeInverse(e, euler);

            int plain = 1;
            for (int i = 0; i < d; i++)
            {
                plain = (plain * C) % n;
            }
            return plain;
        }
    }
}
