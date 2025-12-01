using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary
{
    public class AutokeyVigenere : ICryptographicTechnique<string, string>
    {
        public string Analyse(string plainText, string cipherText)
        {
            cipherText=cipherText.ToLower();
            string s="";
            for (int i = 0; i < plainText.Length; i++)
            {
                int p = plainText[i] - 'a';
                int c = cipherText[i] - 'a';
                int finalNum = (c - p + 26) % 26;
                s+= (char)(finalNum + 'a');
            }
            for (int i = 1; i < s.Length; i++)
            {
                string candidate = s.Substring(0, i);
                if (Encrypt(plainText, candidate)==cipherText)
                    return candidate;
            }
            return null;
            // throw new NotImplementedException();
        }

        public string Decrypt(string cipherText, string key)
        {
            cipherText = cipherText.ToLower();
            string copy = cipherText,plain="";
            char tempKey;
            for (int i = 0; i < copy.Length; i++)
            {
                if (i >= key.Length)
                    tempKey = plain[i - key.Length];
                else
                    tempKey= key[i];

                plain += (char)(((cipherText[i] - 'a') - (tempKey - 'a') + 26) % 26 + 'a');

            }
            return plain;
            //throw new NotImplementedException();
        }

        public string Encrypt(string plainText, string key)
        {
            string copy = plainText;
            int reminder = copy.Length - key.Length;
            if (key.Length!=copy.Length) {
                for (int i = 0; i < reminder; i++)
                    key += copy[i];
            }
            string cipher="";
            for (int i = 0; i < copy.Length; i++)
            {
                cipher += (char)(((copy[i] - 'a') + (key[i % key.Length] - 'a')) % 26 + 'a');

            }
            return cipher;
            //throw new NotImplementedException();
        }
    }
}
