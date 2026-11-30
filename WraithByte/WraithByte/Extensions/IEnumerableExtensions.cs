using System;
using System.Collections.Generic;
using System.Security.Cryptography;
namespace WraithByte.Extensions;

public static class IEnumerableExtensions
{
    public static void Shuffle<T>(this IList<T> values)
    {
        for (int i = values.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (values[i], values[j]) = (values[j], values[i]);
        }
    }
    public static void Swap<T>(this IList<T> values, int i, int j) => (values[i], values[j]) = (values[j], values[i]);
    public static T Random<T>(this IList<T> values) => values[RandomNumberGenerator.GetInt32(values.Count)];
}
