using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Xml.Schema;

namespace SecurityLibrary
{
    public class RepeatingkeyVigenere : ICryptographicTechnique<string, string>
    {
        public string Analyse(string plainText, string cipherText)
        {
            string alphabet = "abcdefghijklmnopqrstuvwxyz";
            plainText = plainText.ToLower();
            cipherText = cipherText.ToLower();
            int index_PT;
            int index_CT;
            string key_text = "";
            for (int i = 0; i < cipherText.Length; i++)
            {
                index_CT = alphabet.IndexOf(cipherText[i]);
                index_PT = alphabet.IndexOf(plainText[i]);
                int key = (index_CT - index_PT + 26) % 26;
                key_text += alphabet[key];
            }
            string temp_key = "";
            temp_key = temp_key + key_text[0];


            for (int i = 1; i < key_text.Length; i++)
            {

                if (cipherText.Equals(Encrypt(plainText, temp_key)))
                    return temp_key;

                temp_key = temp_key + key_text[i];
            }


            return key_text;

        }

        public string Decrypt(string cipherText, string key)
        {
            string alphabet = "abcdefghijklmnopqrstuvwxyz";
            cipherText = cipherText.ToLower();
            char[] new_key = cipherText.ToCharArray();
            int length = cipherText.Length;
            string plain_text = "";
            int temp0 = 0;

            
            while (key.Length != cipherText.Length)
            {
                key = key + key[temp0];
                temp0++;
            }
            int index_cipher;
            int index_key;

            for (int i = 0; i < cipherText.Length; i++)
            {
                index_cipher = alphabet.IndexOf(cipherText[i]);
                index_key = alphabet.IndexOf(key[i]);
                int decrypted_char = (index_cipher - index_key + 26) % 26;
                plain_text += alphabet[decrypted_char];

            }
            return plain_text;
        }

        public string Encrypt(string plainText, string key)
        {
            string alphabet = "abcdefghijklmnopqrstuvwxyz";
            plainText = plainText.ToLower();
            char[] new_key = plainText.ToCharArray();
            int length = plainText.Length;
            string cipher_text = "";
            int temp = 0;

            
            while (key.Length != plainText.Length)
            {
                key = key + key[temp];
                temp++;
            }
            int key_index;
            int PT_index;
            for (int i = 0; i < plainText.Length; i++)
            {
                key_index = alphabet.IndexOf(key[i]);
                PT_index = alphabet.IndexOf(plainText[i]);

                int encrypted_char = (key_index + PT_index) % 26;
                cipher_text += alphabet[encrypted_char];
            }
            return cipher_text;
        }
    }
}