using System.Collections.Generic;
using System.Security.Cryptography;

namespace WraithByte.Obfuscation.Dynamic
{
    public class Utils
    {
        public static string GetName(List<string> ListName, List<string> usedRegisters)
        {
            string register;

            do
            {
                register = ListName[RandomNumberGenerator.GetInt32(0, ListName.Count)];
            } while (usedRegisters.Contains(register));

            usedRegisters.Add(register);

            return register;
        }
    }
}