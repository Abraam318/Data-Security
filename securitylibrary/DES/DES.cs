using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SecurityLibrary.DES
{
    /// <summary>
    /// If the string starts with 0x.... then it's Hexadecimal not string
    /// </summary>
    public class DES : CryptographicTechnique
    {
        public static int[] PC_1 = {57, 49, 41, 33, 25, 17, 9,
                              1, 58, 50, 42, 34, 26, 18,
                              10, 2, 59, 51, 43, 35, 27,
                              19, 11, 3 ,60 ,52, 44, 36,
                              63, 55, 47, 39, 31, 23, 15,
                              7, 62, 54, 46, 38, 30 ,22,
                              14, 6, 61, 53, 45, 37, 29,
                              21, 13, 5, 28, 20, 12, 4};


        public static int[] PC_2 = {14, 17, 11, 24, 1, 5,
                                      3, 28, 15, 6, 21, 10,
                                     23, 19, 12, 4, 26, 8,
                                     16, 7, 27, 20, 13, 2,
                                     41, 52, 31, 37, 47, 55,
                                     30, 40, 51, 45, 33, 48,
                                     44, 49, 39, 56, 34, 53,
                                     46, 42, 50, 36, 29, 32};

        public static int[] text_ip = new int[]{
                                     58,50,42,34,26,18,10,2,
                                     60,52,44,36,28,20,12,4,
                                     62,54,46,38,30,22,14,6,
                                     64,56,48,40,32,24,16,8,
                                     57,49,41,33,25,17,9,1,
                                     59,51,43,35,27,19,11,3,
                                     61,53,45,37,29,21,13,5,
                                     63,55,47,39,31,23,15,7};

        public static int[] expansion_table = new int[]{
                                     32,1,2,3,4,5,4,5,
                                     6,7,8,9,8,9,10,11,
                                     12,13,12,13,14,15,16,17,
                                     16,17,18,19,20,21,20,21,
                                     22,23,24,25,24,25,26,27,
                                     28,29,28,29,30,31,32,1};


        public static int[] invereIP = {40, 8 ,48, 16, 56, 24, 64 ,32,
                                     39, 7, 47 ,15 ,55 ,23, 63, 31,
                                     38, 6 ,46 ,14 ,54 ,22 ,62, 30,
                                     37, 5 ,45 ,13 ,53 ,21 ,61, 29,
                                     36, 4 ,44 ,12 ,52 ,20, 60, 28,
                                     35, 3 ,43 ,11 ,51 ,19, 59, 27,
                                     34, 2 ,42 ,10 ,50 ,18, 58, 26,
                                     33, 1 ,41 ,9 ,49 ,17 ,57, 25};

        public static int[,,] sbox = new int[,,]
                {
                     {
                         { 14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7 },
                         { 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8 },
                         { 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0 },
                         { 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13 }
                     },
                     {
                         { 15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10 },
                         { 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5 },
                         { 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15 },
                         { 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}
                     },
                     {
                         { 10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8 },
                         { 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1 },
                         { 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7 },
                         { 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12 }
                     },
                     {
                         { 7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15 },
                         { 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9 },
                         { 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4 },
                         { 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14 }
                     },
                     {
                         { 2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9 },
                         { 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6 },
                         { 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14 },
                         { 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3 }
                     },
                     {
                         { 12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11 },
                         { 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8 },
                         { 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6 },
                         { 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13 }
                     },
                     {
                         { 4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},
                         { 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
                         { 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},
                         { 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}
                     },
                     {
                         { 13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7 },
                         { 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2 },
                         { 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8 },
                         { 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11 }
                     }
            };


        public static int[] sbox_permutation = new int[]{
                                 16,7,20,21,29,12,28,17,
                                 1,15,23,26,5,18,31,10,
                                 2,8,24,14,32,27,3,9,
                                 19,13,30,6,22,11,4,25};

        public static string PC1(string key)
        {
            string permutedKey = "";

            for (int i = 0; i < PC_1.Length; i++)
            {
                int keyIndex = PC_1[i] - 1;
                permutedKey += key[keyIndex];
            }
            return permutedKey; // C0 D0
        }

        public static void GenerateSubKey(string permutedKey, string[] subKey)
        {

            //splite key to 2 subkeys of length 28

            string subKeyLeft;
            string subKeyRight;
            string key = permutedKey;
            for (int i = 1; i <= 16; i++)
            {
                subKeyLeft = "";
                subKeyRight = "";

                subKeyLeft = key.Substring(0, 28); // Ci
                subKeyRight = key.Substring(28, 28); // Di
                if (i == 1 || i == 2 || i == 9 || i == 16)
                {
                    char firstBitLeft = subKeyLeft[0];
                    subKeyLeft = subKeyLeft.Substring(1, 27) + firstBitLeft;

                    char firstBitRight = subKeyRight[0];
                    subKeyRight = subKeyRight.Substring(1, 27) + firstBitRight;
                }
                else
                {
                    string firstTwoBitsLeft = subKeyLeft.Substring(0, 2);
                    subKeyLeft = subKeyLeft.Substring(2, 26) + firstTwoBitsLeft;

                    string firstTwoBitsRight = subKeyRight.Substring(0, 2);
                    subKeyRight = subKeyRight.Substring(2, 26) + firstTwoBitsRight;

                }

                subKey[i] = subKeyLeft + subKeyRight;
                key = subKey[i];
            }
        }
        public static string PC2(string key)
        {
            string permutedKey = "";
            int index;
            for (int i = 0; i < PC_2.Length; i++)
            {
                index = PC_2[i] - 1;
                permutedKey += key[index];
            }

            return permutedKey;
        }


        public static string ConvertHexToBinary(string hex)
        {
            if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                hex = hex.Substring(2);
            }
            string binary = Convert.ToString(Convert.ToInt64(hex, 16), 2).PadLeft(hex.Length * 4, '0');
            return binary;
        }

        public static string ConvertBinaryToHex(string binary)
        {
            int remainder = binary.Length % 4;
            if (remainder != 0)
                binary = binary.PadLeft(binary.Length + (4 - remainder), '0');

            System.Text.StringBuilder hex = new System.Text.StringBuilder();

            for (int i = 0; i < binary.Length; i += 4)
            {
                string binaryChunk = binary.Substring(i, 4);

                int decimalValue = Convert.ToInt32(binaryChunk, 2);

                hex.Append(decimalValue.ToString("X"));
            }

            return "0x" + hex.ToString();
        }

        public static string Permute(string originalText)
        {
            string permutedText = "";
            int index;
            for (int i = 0; i < text_ip.Length; i++)
            {
                index = text_ip[i] - 1;
                permutedText += originalText[index];
            }
            return permutedText;
        }

        public static string InversePermute(string cipherText)
        {
            string permutedCipher = "";
            int index;
            for (int i = 0; i < invereIP.Length; i++)
            {
                index = invereIP[i] - 1;
                permutedCipher += cipherText[index];
            }
            return permutedCipher;
        }

        public static string XOR(string binarytext1, string binarytext2)
        {
            string result = "";
            for (int i = 0; i < binarytext1.Length; i++)
            {
                if (binarytext1[i] == binarytext2[i])
                    result += "0";

                else
                    result += "1";
            }
            return result;
        }

        public static string ExpandRightPart(string subKey, string rightPart)
        {
            string expandedRight = "";
            int index;
            for (int i = 0; i < expansion_table.Length; i++)
            {
                index = expansion_table[i] - 1;
                expandedRight += rightPart[index];
            }
            expandedRight = XOR(expandedRight, subKey);
            return expandedRight;
        }

        public static string SBox(string rightPart)
        {
            string[] subStrings = new string[8];
            string sBoxed = "";

            int value = 0;
            for (int i = 0; i < 8; i++)
            {
                subStrings[i] = rightPart.Substring(i * 6, 6);

                string row = subStrings[i].First().ToString() + subStrings[i].Last().ToString(); ;
                string column = subStrings[i].Substring(1, 4);

                int rowNum = Convert.ToInt32(row, 2);
                int columnNum = Convert.ToInt32(column, 2);

                value = sbox[i, rowNum, columnNum];

                string SBoxOutput = Convert.ToString(value, 2);

                sBoxed += SBoxOutput.PadLeft(4, '0');
            }
            return sBoxed;
        }

        public static string PermuteAfterSBox(string sBoxed)
        {
            string permutedSBoxed = "";

            for (int i = 0; i < sbox_permutation.Length; i++)
            {
                int textIndex = sbox_permutation[i] - 1;
                permutedSBoxed += sBoxed[textIndex];
            }
            return permutedSBoxed;
        }

        public override string Decrypt(string cipherText, string key)
        {
            //throw new NotImplementedException();
            string binaryKey = ConvertHexToBinary(key);
            string binaryCipherText = ConvertHexToBinary(cipherText);

            string permutedCipherText = Permute(binaryCipherText);
            string leftHalf = permutedCipherText.Substring(0, 32);
            string rightHalf = permutedCipherText.Substring(32, 32);

            string permutedKey = PC1(binaryKey);
            string[] roundKeys = new string[17];
            GenerateSubKey(permutedKey, roundKeys); // Generate 16 subkeys

            // 16 Rounds (reverse order)
            for (int round = 16; round >= 1; round--)
            {
                string roundKey = PC2(roundKeys[round]);
                string expandedRight = ExpandRightPart(roundKey, rightHalf);
                string sBoxOutput = SBox(expandedRight);
                string permutedSBoxOutput = PermuteAfterSBox(sBoxOutput);
                string newRightHalf = XOR(leftHalf, permutedSBoxOutput);

                leftHalf = rightHalf;
                rightHalf = newRightHalf;
            }

            string final = rightHalf + leftHalf;
            string binaryPlainText = InversePermute(final);

            return ConvertBinaryToHex(binaryPlainText);

        }

        public override string Encrypt(string plainText, string key)
        {
            //throw new NotImplementedException();
            string binaryKey = ConvertHexToBinary(key);
            string binaryPlainText = ConvertHexToBinary(plainText);

            string permutedPlainText = Permute(binaryPlainText);
            string leftHalf = permutedPlainText.Substring(0, 32);
            string rightHalf = permutedPlainText.Substring(32, 32);

            string permutedKey = PC1(binaryKey);

            // Generate 16 subkeys
            string[] roundKeys = new string[17];
            GenerateSubKey(permutedKey, roundKeys);

            // 16 Rounds
            for (int round = 1; round <= 16; round++)
            {
                string roundKey = PC2(roundKeys[round]);
                string expandedRightHalf = ExpandRightPart(roundKey, rightHalf);
                string sBoxOutput = SBox(expandedRightHalf);
                string permutedSBoxOutput = PermuteAfterSBox(sBoxOutput);
                string newRightHalf = XOR(leftHalf, permutedSBoxOutput);

                leftHalf = rightHalf;
                rightHalf = newRightHalf;
            }

            string final = InversePermute(rightHalf + leftHalf);
            return ConvertBinaryToHex(final);
        }
    }
}