using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary.AES
{
    public class ExtendedEuclid
    {
        public int fixMod(int n, int m)
        {
            int result = n % m;
            return result < 0 ? result + m : result;
        }

        public int GetMultiplicativeInverse(int number, int baseN)
        {
            int a1 = 1, a2 = 0, a3 = baseN;
            int b1 = 0, b2 = 1, b3 = number;
            int quotient;

            while (b3 > 1)
            {
                quotient = a3 / b3;

                int t1 = a1 - quotient * b1;
                int t2 = a2 - quotient * b2;
                int t3 = a3 - quotient * b3;

                a1 = b1; b1 = t1;
                a2 = b2; b2 = t2;
                a3 = b3; b3 = t3;
            }

            if (b3 == 1)
                return b2 < 0 ? fixMod(b2, baseN) : b2;

            return -1;
        }
    }
}
