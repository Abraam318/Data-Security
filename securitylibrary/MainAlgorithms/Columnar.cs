using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary
{
    public class Columnar : ICryptographicTechnique<string, List<int>>
    {
        public List<int> Analyse(string plainText, string cipherText)
        {
            //  throw new NotImplementedException();
            plainText = plainText.ToLower();
            cipherText = cipherText.ToLower();

            List<int> arr = new List<int>();
            bool foundKey=false;
            
            for (int i = 2; i <= 9; i++)
            {
                foundKey = true;
                int row;
            
                if (plainText.Length % i == 0)
                    row = plainText.Length/i;
                else
                    row = plainText.Length / i + 1;

              
                string[,] matrix=new string[row,i];
                int index = 0;
                
                for (int j = 0; j < row; j++)
                {
                    for (int k = 0; k < i; k++)
                    {
                        if (index < plainText.Length)
                            matrix[j, k] = plainText[index].ToString();
                          
                        else
                            matrix[j, k] = "";
                
                        index++;
                    }
                }

                List<string> splitPlaintext = new List<string>();
                
                for (int j = 0; j < i; j++)
                {
                    string s = "";
                    for (int k = 0; k < row; k++)
                    {
                        s += matrix[k, j];
                    }
                    splitPlaintext.Add(s);
                }
                
                string copy = cipherText;
                SortedDictionary<int,int> storeKey = new SortedDictionary<int, int>();// key postion in ciphertext , value postion in matrix 
                
                foreach(string s in splitPlaintext)
                {
                    int subOfcipher = copy.IndexOf(s);
                    if (subOfcipher != -1)
                    {
                        storeKey.Add(subOfcipher, splitPlaintext.IndexOf(s) + 1);
                        string replace = "";
                       
                        for (int k = 0; k < s.Length; k++)
                            replace += "~";

                        copy=copy.Replace(s, replace);
                    }
                    else
                    {
                        foundKey = false;
                        break;
                    }
                }
                if(foundKey)
                {
                    for (int k = 0; k < i+1; k++)
                        arr.Add(0);
                    
                    for (int k = 0;k<i;k++)
                    {
                        int pos = storeKey.ElementAt(k).Value;
                        arr[pos] = k + 1;
                    }

                    List<int> keys = new List<int>();
                    
                    for(int k = 1;k<i+1;k++)
                        keys.Add(arr[k]);
                    
                    return keys;
                }
            }
            return null;
        }

        public string Decrypt(string cipherText, List<int> key)
        {
            // throw new NotImplementedException();
            string s = cipherText;
            List<string> matrix = new List<string>();
            List<int> sortedKey = new List<int>();

            for (int i = 0; i < key.Count; i++) {
                sortedKey.Add(key[i]);
            }
            sortedKey.Sort();

            for (int k = 0; k <= key.Count; k++)
                matrix.Add("");

            int sizeOfKey=key.Count;
            int cipherSize = cipherText.Length;
            
            for (int k = 0; k < key.Count; k++)
            {
                int size;
            
                if (cipherSize % sizeOfKey != 0)
                    size = cipherSize / sizeOfKey + 1;
            
                else
                    size = cipherSize / sizeOfKey;

                cipherSize-=size;
                sizeOfKey--;

                    for (int i = 0; i < size; i++) 
                        matrix[sortedKey[k]] += s[i];

                s = s.Remove(0, size);
                    
            }
            string res = "";
            for (int i = 0; i < matrix[sortedKey[0]].Length; i++) {
                for (int j = 0; j < key.Count; j++)
                {
                    if (matrix[key[j]].Length <= i)
                        break;
                    res += matrix[key[j]][i];
                }
            }
            return res;
        }

        public string Encrypt(string plainText, List<int> key)
        {
            string s = plainText;
            List<string> matrix = new List<string>();
            
            for(int k=0;k<=key.Count;k++)
                matrix.Add("");

            int i=0;
            
            while(i<s.Length)
            {
                for(int j = 0; j < key.Count; j++)
                {
                    if (i >= s.Length)
                        break;
                   
                    matrix[key[j]] += s[i];
                    i++;
                }
            }
            
            string result="";
            key.Sort();
            
            for(int j = 0;j < key.Count; j++)
                result+= matrix[key[j]];
            
            // throw new NotImplementedException();
            return result;
        }
    }
}
