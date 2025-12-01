using System;
using System.Collections.Generic;
using System.Security.Permissions;
namespace SecurityLibrary
{
    public class RailFence : ICryptographicTechnique<string, int>
    {
        public int Analyse(string plainText, string cipherText)
        {
            for (int i = 2;i<1000 ; i++)
            {
                string res = Encrypt(plainText, i);
                if ( res.ToUpper() == cipherText || res.ToLower() == cipherText|| res == cipherText)
                    return i;
            //    else 
              //      return 0;
                //throw new NotImplementedException();
            }
            return 0;
        }

        public string Decrypt(string cipherText, int key)
        {
            string s = cipherText;
            List<string> decrypt = new List<string> ();
            for (int i = 0; i < key; i++)
                decrypt.Add("");
            int storedkey = key;
            int size = s.Length;
            int count = 0;
            for (int j = 0; j < storedkey; j++)
            {

                if (size % key == 0)
                { count = size / key; size -= count; }
                else
                { count = size / key + 1; size -= count; }

                key--;

                for (int i = 0; i < count; i++)
                    decrypt[j] += s[i];

                s=s.Remove(0, count);
            }

            string result="";

            for (int i = 0; i < decrypt[0].Length; i++)
                for (int j = 0; j < storedkey; j++)
                {
                    if (decrypt[j].Length>i)
                    result += decrypt[j][i];
                }
            //throw new NotImplementedException();
            return result;
        }

        public string Encrypt(string plainText, int key)
        {
            string s = plainText;
            List<string> encrypt = new List<string>();
            for (int i = 0; i < key; i++)
                encrypt.Add("");
            
            for (int i = 0; i < s.Length; i += key)
            {
                for (int j = 0; j < key; j++)
                {
                    if (i + j < s.Length)
                        encrypt[j] += s[i + j];
                }
            }

            string result="";
            for (int i = 0;i<key; i++)
                result += encrypt[i];

            return result;
            //throw new NotImplementedException();
        }
    }
}
