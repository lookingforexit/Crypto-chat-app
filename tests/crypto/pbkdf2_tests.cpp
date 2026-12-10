#include <gtest/gtest.h>
#include <algorithm>
#include <future>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include "crypto/key_derivation.hpp"

namespace {
    std::span<const std::byte> Bytes(std::string_view value) {
        return std::as_bytes(std::span(value.data(), value.size()));
    }

    std::vector<std::byte> Pattern(std::size_t size) {
        std::vector<std::byte> result(size);
        for (std::size_t i = 0; i < size; ++i) {
            result[i] = static_cast<std::byte>((i * 37 + 11) & 0xff);
        }

        return result;
    }

    std::string Hex(std::span<const std::byte> bytes) {
        std::string result;
        for (const auto byte : bytes) {
            const auto value = std::to_integer<unsigned>(byte);
            result += "0123456789abcdef"[value >> 4];
            result += "0123456789abcdef"[value & 15];
        }

        return result;
    }

    struct Vector {
        std::size_t password_size;
        std::size_t salt_size;
        std::uint32_t iterations;
        std::size_t key_size;
        const char* expected;
    };

    const Vector vectors[]{
        {0, 0, 1, 1, "f7"},
        {0, 1, 2, 31, "5ee627a31e874dff9a5e10188a953c9fafe4dc1c84d5e2839f8cb23a07e1c1"},
        {0, 15, 17, 32, "aa8b659fb4a80c4f0835ea270ee1de7027e7d2bee62b05c993ff3924ff264ee3"},
        {0, 16, 1, 33, "a2ce86f227ee036f968387999c1f1c156f12987b9cffcad47c305dc741b7f734e3"},
        {0, 51, 2, 63, "396365f8f6f939731aecab329d5d1a50ab9d817d17b1a97505249135e8eeddea964c6de0819dfecd891df8032d7bdf2ad62529c99e9a2e7058088eb6c195c6"},
        {0, 52, 17, 64, "8067093840b9e3ca70bc2fc55cf9742a17332bb53db68322727bdba8083a3c0148f4d92feb5129f396b8f2605491aac2a3e6fa7954dfc543bb74624d8fbd206a"},
        {0, 55, 1, 65, "4511a7f7d778e436b1e60cf2a05d0395297ba73c5c885cd2bc6ae291926a6f6092a7f5660f64cbd6c78c346f76b3699c53a3a0f75614e06ef5bd764d9c3216eb51"},
        {0, 56, 2, 1, "6a"},
        {0, 63, 17, 31, "304e228d21662c1c9e0eb3dc80481110b3b8e88dcfbc9d18c2df11ab7bb3cc"},
        {0, 64, 1, 32, "51d60c38e469064fd62dc895d4e3240b11aee17cc2badf7a5df7e82d0d6f723e"},
        {0, 65, 2, 33, "94c908be559214346f2b504735db9b1aee265534ccfe533d7c56cdd6f04257349c"},
        {0, 128, 17, 63, "972c354d9dcba4403df6254c1e56ff7c24ba14918614667a6759b7f9a607635434663bb028d198553d8d6ec2720d14ff8fdc4648e3b5ca197616596d0b4262"},
        {1, 0, 2, 31, "f9ea61b5561b7bfd324dd8d3312aaebac72c3f32b80f2d2e722e99ac56cffb"},
        {1, 1, 17, 32, "ba4c32f6a8fed918d2f411f0c07b63cd8df2cd965a6b88d449962df6fdacf9aa"},
        {1, 15, 1, 33, "99a6ef9f66f7fbb4e2738b45ed7295ca08d838568c73f9c8b64779a7d7de90b2fd"},
        {1, 16, 2, 63, "75d115a9ff655263e85822d30b2b9699f1458510a5ed8e3ffecc20dcf6f60086f0d9e8eaff15a0fb235804c52934d2d10a1d87104509b52ba4e9f11d4adab4"},
        {1, 51, 17, 64, "a47151905955ffbb032604338c529aa23d0da35d885443472a747ca9199678a83dd7258560b8222fbe5310f6a7177b2ee74c5c458697b6ae862605e40fa21574"},
        {1, 52, 1, 65, "56fbb6b673e792ae4f32c861182bd70100a038116a91dacc57fbe167875258ab0f50e0b894efcdd5fcdec228c71087d2ebd97a71c5c5014f32081e7da41319e7e9"},
        {1, 55, 2, 1, "e5"},
        {1, 56, 17, 31, "5b9bdd346d5199d33a9a5e1ad1472f07ee5fed4b3dee9caf7e2c4c888d928f"},
        {1, 63, 1, 32, "16491ad1d98816375d460e8ad04a90c8af4a124afdc5dfadec426923a22b9b15"},
        {1, 64, 2, 33, "1d00be0ac82b3ab88292f81b1cee4db9bb1f9ba364183f81879d0a7f1930b10a25"},
        {1, 65, 17, 63, "63be349bc0b08a597b44c6132810a882e8e24718d381c7d182ea81579b065dcd60a9d5e085aec8858cc39d7031686b370a74aebea2355a56c9d4548266a75a"},
        {1, 128, 1, 64, "c1764be52cf1a54459b247bda3db16521e5c59f050bf74d5c8b8ed30c95321ee5c7df8e1a9aefac2b48fc1792ae4be0323c8d26e2eae63d4de6a779789ca8802"},
        {31, 0, 17, 32, "94cefbdf2950d851fb583f4c8ebba4ad4a8da9bba2f712ff8e42a4c46fa761c2"},
        {31, 1, 1, 33, "21c2bc228dcb2a4dad24c34fb7f37b6599ff5bb7ec332dacb3e1fe4993ee12a11b"},
        {31, 15, 2, 63, "16666ce3277b2f27b4b60450531c916a0db9b836b13abe1e29e5efc2f82aaa4a607226f02bbd41f6c8dd8d128c0d13acce216591174976a4417d28323195b4"},
        {31, 16, 17, 64, "606e81013e54d83883afd5933a7233f0440d3f50c0ff309e8a2b0a5c992e081d574e8cbad37e8e71d427b55f2062e160bd6ce78bc43a102452bc0c4e3f3bb69e"},
        {31, 51, 1, 65, "cfab1a12149c819a976aaac5850c1a6349c135424906d92343bc5ae11a25dea6fb1180224fc04e62f1e073099208b92d5ccc516770fae53beb89c073cbfc9be6e0"},
        {31, 52, 2, 1, "82"},
        {31, 55, 17, 31, "99155975fa684b914af13e8e9eaaae8648538e4ee5dc458c828e5aa57ab726"},
        {31, 56, 1, 32, "aaaec40e3e16dd806fd408fbe049f18366a139d992f46d9e8583177388d16268"},
        {31, 63, 2, 33, "f3b548f6dc2cfcdd6b6d54d180c69982b600722259772be25cd312b5e15222a7f4"},
        {31, 64, 17, 63, "5fe667faa40fd8c3ea0b4a49c1f911d1ab972ec362fadc7e226d97840391de027b25a111243fbd7a3ea6165bcda234af759c5026411cf16b3477705f0074d5"},
        {31, 65, 1, 64, "15bbbee9e5ec6d3f3e26018e559556279c50248aa04839df5425c07ea0c37b5c5e3a259622fd5bd1fd2b1d852e978b08fff5b39df67c384a3e91e8cfbb16a444"},
        {31, 128, 2, 65, "f4fe38a46db09443eea3b22397942ac0c15eea1c259ada2f3d6d2a2b7e3720f46bff1ea17c777f6aa8a004a5009a62c48aebcba34f97679ee3fd1d2cdc8e4c3006"},
        {32, 0, 1, 33, "173f519a7757538114290fd5da259b062137a48c5a69dbbd52c2f8e12a0a91358a"},
        {32, 1, 2, 63, "ba4954cc29418a0c7a26b6f4586cb6bb8d6bff860f7b5c0267a49285bdcffa37631d834bf78fd96d6b22f5d76d7a6cf83073caad7f6c8e741e66e2c1c326d1"},
        {32, 15, 17, 64, "93eef03177ae2d4681ece29fe8167dfa71e88cdf67877c8a3525ec19411ec836903a9f12a60ba265238505f7d5ae51acb592c28e73e2ea65c085a7d22890f432"},
        {32, 16, 1, 65, "35c85f9e9e3dac29b4276ff099fd3370310fe1cfa7b9fe5758a4c060dc1fe3e4abdc585788edcf6ee1c3b9cbdf25488ff31fd3467e77b4167bf743483876e2070e"},
        {32, 51, 2, 1, "17"},
        {32, 52, 17, 31, "e556b20d4f4f2c9593355a5b7066b8582590d5fba87ff604351c05c5fff3a2"},
        {32, 55, 1, 32, "5d68f981cc8b5b3eafd2e02ef20ed930f9886c8f8cded793da416a766f9fa617"},
        {32, 56, 2, 33, "f0e1c47739f2a7e7cf2a52b730575d8164df55d3f62261fc1e8dcec2553e1efb95"},
        {32, 63, 17, 63, "9f9d2691085725062fec5ce85bc75181d5de266438058d92e72ebeff6d40ecb5fb31e523f3d19cf180e42bd3cf6c63e8636db4615a5e7f3dbd9fad3d18fb7d"},
        {32, 64, 1, 64, "202b10030f3a23616c193ab5dea0fe1cd1cf9108c056612e3753643cbee931f52f5f4ffdc49bca1a95902243b9cb899f02b66b830e236afb13798389b4b290f1"},
        {32, 65, 2, 65, "7705988116e2d1a2ec77a5abd040c266eec1702ec083ac8de56cd6e01813b0dd7b17ce23bd4024d6ea785b86ad7d4b008a2e8538172531fbd2f7dfa59777ed7d72"},
        {32, 128, 17, 1, "32"},
        {63, 0, 2, 63, "56d81a1554429bbeed61f35dab814f6c7e1d95d75ffa0573825eef97385c8f1c8e65e15f0caa44f725b6e926c5a650cb942284b7a184f4c2e44fdba3ec1fd5"},
        {63, 1, 17, 64, "c6e023d05cb3bb784b0eb0f42feb39a413c3ff642ae34dd2effa907fd0fb1d31c97c7710d332bc3317419eeeaa93f7dffb2f5a920828a2bcbaf17a2cd6c0993b"},
        {63, 15, 1, 65, "b294ec737972d09435b42c38f9ccc94685a3960e403cd89a22781a2a95917068d8068165eaffd13cd958bce637cc5bcdea1397cadf4f7a8a7c13be54ba4dc78568"},
        {63, 16, 2, 1, "0a"},
        {63, 51, 17, 31, "17d500a8096175dab954de023317f483c0c0fb9147ff2ccc83bbf1759338cb"},
        {63, 52, 1, 32, "e4230926e76d01f29c06492e2ada977c3bee5e4602148f3572c75374399df46c"},
        {63, 55, 2, 33, "ec8589b3427c30e443bedc57fd66803728e24b6911b3ab5621677ce27ee2d80e79"},
        {63, 56, 17, 63, "94df946fba1ffc1932b91fc0658f9fa6d7626b3031b13ec8b81d07021f34bc0d1198530dbf3fa697b46353620bc5d300ca255403ba6ad70969911a4daefd48"},
        {63, 63, 1, 64, "31655a1711af2ca2ade607d96171e9f7ca23e23d00bf327510fdd7a02bae163651200ebbc6374c033fe958d2333e4f098ed9e48058d773771aad96894dff1528"},
        {63, 64, 2, 65, "0300351203185eb31fa3129c58103f44d4846cc2b10389226dab9f5cfad97d54a52283e9cd37e8b0a4b6567639af6b814ab52441815f548905e1f6639d5a6cd18d"},
        {63, 65, 17, 1, "78"},
        {63, 128, 1, 31, "673a099f2a4eed37cf67f7d100926873eaf98d171c7bf7fd140a4d25644860"},
        {64, 0, 17, 64, "ad6e9f1b5e777cd711a9a05e8aff2b9af6ec9dee2f3f1aaa0c4786208a6ee0b066c6d90205426055663c7e8f75cb18ffc79dfa1036a6fc402b01827946fe94c3"},
        {64, 1, 1, 65, "9d8ee76f2fb65bdf043e9226f098ef0bd000011285bb07105330ba88312b0d2451fe564ee3bca4a29b96241dabf33ad0e17481ab854b799fdce8bf83927019cf99"},
        {64, 15, 2, 1, "01"},
        {64, 16, 17, 31, "51f4178862b8be00a431233ba662e90cb14f60eca4c0611464e71024a4448a"},
        {64, 51, 1, 32, "843441542a8af420ce4a60fef00793c0e7df84a80230f1d29b07b3cb1a428d7a"},
        {64, 52, 2, 33, "f5280690ee91e7a87419d80b5ae77c55f7c201b56676f43cd5fc6883afb7d79452"},
        {64, 55, 17, 63, "1aadbfbfd05ca55c70a7ceeb8fa8fbe6c90f2dd74c6b428583db6a687e764f88ef6f0b2265b5e295380f8c8a6710f46ca5c4e9dd427849715e91a5dcd59e25"},
        {64, 56, 1, 64, "1e33a9761bb45fcf0a0fb32ee193ec71b8043ea2f15a0d470bb12d7f9a218e08ef6a4ae77242d3fc223818efc6a96b91d7f8e9090b1f3e554e3700db6ae59d14"},
        {64, 63, 2, 65, "c33a155f0aa170ed6eca3a3e59823bb2168024050f1441ec8b0abcda1746658db658da1db9d82dbe3ed5c8bee1f4aa9fde928e7be9b3be0074b7fcea29e1f09943"},
        {64, 64, 17, 1, "fa"},
        {64, 65, 1, 31, "d9b39cdf3a2689b3c596f58720dd02e38b634560a0e6e9803b3c5880ab01a7"},
        {64, 128, 2, 32, "d3a44fabc6ba1106627ca0d133ddcf3f2ba68e1168a24786e64b5abb81ac2fe9"},
        {65, 0, 1, 65, "815ae0ddcda5870eddd4fa78c5d92203e52b938ff667acf811f4eeb75724f58c082973e122a104a3e2593faf78726b92503f64df903c7256adb011ebd430d27892"},
        {65, 1, 2, 1, "4b"},
        {65, 15, 17, 31, "8ab004e84e29e0e82775157ed09cdef9e9ab6afdaa0c4cdb84447ba570eee8"},
        {65, 16, 1, 32, "f3f2cb3ed60cb1fa6693438ce9fe76eb704fa417c0d64407abf117b9f527e8fc"},
        {65, 51, 2, 33, "d8a295b751e907a0e46e0d37645bb76db1854ebd390ef57ffcece8e0cb7735b0d4"},
        {65, 52, 17, 63, "1e9a167d461006c66f7be23509e2b91a1a7e9275a56271af37fbb3d2baaf071b9d9f63c3d420c3bc3993c8fceb507a137b7dec2c4225363a30676417d558ed"},
        {65, 55, 1, 64, "ffbf6d59c5f44d188ced1a7a1ee7b4273b35c8080aa9c726a979cd7ba5af5fbea47fc9dce78c38ae2f6b5303a522b4b99ec60842006a361056efdf23e551e069"},
        {65, 56, 2, 65, "105d3cd5e8c66b02d86f43aed3a32935d34998a57313aa4a4ae0119595c765295ebaa075c7b187f4f76c1578aea873f4930cd8c359ebec35c16d1b3c62bea9367c"},
        {65, 63, 17, 1, "38"},
        {65, 64, 1, 31, "ccc59ea03ac81d47de8f215bfec8aeff76f5e35a39cd7a22472d998eff7926"},
        {65, 65, 2, 32, "178ce0f6f2edf45966f1a77553089a0fe812d9dd7a713c58d4f7ebb7f8e1c8b0"},
        {65, 128, 17, 33, "90e4b519fa3f588708fdec18f17cec2243be704f2856343a396e6c14362284d3c8"},
        {119, 0, 2, 1, "63"},
        {119, 1, 17, 31, "79caa7ae7ae2e940f51ebb30b8aaf04a66c9d8ca01832438bc151661b602fc"},
        {119, 15, 1, 32, "2acb234e71c4dc7d3c23c43e917b9debdd4235744b7955cde875a041806a3f95"},
        {119, 16, 2, 33, "30c63ded217be1aed072499121dac0e8f49d55684ad9c6a699a514164c18fd5c07"},
        {119, 51, 17, 63, "90f0bb3c0124cfc0fcbe4804ac9d0973874ce77f2583332431a0176806e3d4703d85cd35962ac07249205fce76cef94e408897ad9310be02d4389bdf54d3e3"},
        {119, 52, 1, 64, "b25dd761889f008804af0821976bfdce04753e4a48721adaa9f6dd0a47b517b3958f19e8a6a3798ab4f97c1e995dd78b41a6d1385f8196a450bedb53e9ec6ef3"},
        {119, 55, 2, 65, "bdc3aa158a475e6f13a2a0e7b4637729e08e286d882f659e1bae3d55f1ebdfd2a3669deedf012611a52fe6f01ed1610e41d7d121989263c47cdccf465283dee2ea"},
        {119, 56, 17, 1, "f5"},
        {119, 63, 1, 31, "a3ff1fd579db0611543a4312f011a36d21ed7b88e96a2c311f558f93d873ce"},
        {119, 64, 2, 32, "8879f5becc6dee90e9e38820e7173f4462c95034c8a1d94042de0a0c751cf6eb"},
        {119, 65, 17, 33, "fe20776f1e6e8ff28233b95ffb19931bf758ab500c3a0b026bdfccb24afb1e8f5f"},
        {119, 128, 1, 63, "1cc9ccf0802e4c501974592df788efcf016174016209c7f59a5c4017aba965dec2293e7ccac46bf8a788aa176bd8ca7d4ee43d5a66b8b2dc0b0c3867370492"},
        {120, 0, 17, 31, "cfdc787a00552ff95cb99e9d97fe42b680070e70e2e5b6eab53016adcce454"},
        {120, 1, 1, 32, "7e3b2d7b5ff64c82a2130f271f808111ad90cf44de2cf3de60fa3a4fbc457881"},
        {120, 15, 2, 33, "92c8c39abc2a481fce169b4dd5ea92ea54a6d0e9c9bfa6e89a263404807a2bafa5"},
        {120, 16, 17, 63, "1558b99f7d25a84301da4df864b9c3d027b5bf9853f7fa56c3aad56f903b7aa36f51649eba146bb067e56da841232a4720086bc688e6f0fc425515f6ddf14b"},
        {120, 51, 1, 64, "222b9e01b59ecd4c6a4aa4f573180c08079bdfdba15cb851c427eb95f0accb3905180ff0c7018a5af3d141587d69ec663b423d771d29e8706ae566972b8586f2"},
        {120, 52, 2, 65, "ef9ba83d48e26aa28dfca7f939de88b12b15624c1bcf9272577b52716248e566be8d017bb808537594d1c3fe34b3b0bdf799fa7eef95c12d729ce976117c05b6e6"},
        {120, 55, 17, 1, "b6"},
        {120, 56, 1, 31, "cc77f41e248862cb5f635b6c2aa2e0c4fb2ca3ef1ea2d536b84e97e27e53b4"},
        {120, 63, 2, 32, "d891919fb3afda772916e93887489d409b664b2a59569d964c929663926f30ac"},
        {120, 64, 17, 33, "5475887cd34b834bea2b7cba18344d2091682a73c9e9d03677b1aa1e85ff99b0d4"},
        {120, 65, 1, 63, "ee4c85b22d2b129b874bb8aa742a31cc00c8e9859e6fb9b69eb4e65034c9189db84827f43922b33afdd1ee30e9b83c595dc5f043fa21deff59558d8b529d2c"},
        {120, 128, 2, 64, "9a539cd124388f7163a28aa1cfbe1c3d991e3ceafa7cc5ec7a3c351d0975cd265f790da76c64c3d67fd73f37104fa67e3df32faf1a486a3ea20f6d7c1e7da392"},
        {129, 0, 1, 32, "8cf592a20fb4ad476848ac4f06aa009c509ecc1bc321d6bd928fce8d17848835"},
        {129, 1, 2, 33, "0f9c79b47e7aa14612e0e6e872364d061d03ba94eec827cc3c573d0a3971180ec0"},
        {129, 15, 17, 63, "1ffb5461d019007eda12b993ac04b3c6b836d402c085f9c8389b6ffb5cad6977737756bcf7b697f491b5f21544f0b19069812ce004c1b5d6edad6c79337f6f"},
        {129, 16, 1, 64, "4e6c9e590cea16428441c95e6d6b0f35331872abe240fb0e7d076e5a938092d608e8c242009d8678ebecaa068125e239a6d3e32f1f6cbd7a82a85032168ca481"},
        {129, 51, 2, 65, "0c337663f8767230cc490f48fdbd11ecaf8ef91a8f3cc7578735fc80de54c3360b8669f4c5b55e80c7df86d746d3d42f2efc25d64c70535da860fd97016f091eb3"},
        {129, 52, 17, 1, "72"},
        {129, 55, 1, 31, "3b2546cb1a997ee62588cd4098e84f6e1fcf4dfa0801a685496d5b57201a86"},
        {129, 56, 2, 32, "8d530a13691cf0ba64a013605422e8f899ff71828ddbbe48880bd2bae86cc95d"},
        {129, 63, 17, 33, "c814783722933af196ed6afa65455da6e65236db95809df4c2c0a602f80eb8fbe4"},
        {129, 64, 1, 63, "32d077cf934a71c1aee457123264cc2e859e89a64514f6e7b6613f36f819834f070ee975eda8b5b32e5c366019fd7d646b1afee511befbc8ee39cf036e3265"},
        {129, 65, 2, 64, "321773f528f9991851f8b54d588fa5a3f6c6ac3c6cb560225443d52c83212849a2af17b1d7fc5fef1fe64d4eac2b90ca54592940020a8733a5cd7ed1826cba7a"},
        {129, 128, 17, 65, "753eb5cf9b6dc4a6d73caeb128bea7f3301274b5a242748912c0ef3f440ddbd0151097dae3b68a11d8c97a9944cd101bf616fe30f0556f32a5c8cfdaa57b4f68f0"},
    };

    class Pbkdf2Vectors : public testing::TestWithParam<std::size_t> {};
}

TEST_P(Pbkdf2Vectors, IndependentAnswerAndUnalignedInputs) {
    const auto& vector = vectors[GetParam()];
    auto password = Pattern(vector.password_size);
    auto salt = Pattern(vector.salt_size);
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(password, salt, vector.iterations, vector.key_size)), vector.expected);
    EXPECT_EQ(password, Pattern(vector.password_size));
    EXPECT_EQ(salt, Pattern(vector.salt_size));
    password.insert(password.begin(), std::byte{255});
    salt.insert(salt.begin(), std::byte{255});
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(std::span(password).subspan(1), std::span(salt).subspan(1),
                                        vector.iterations, vector.key_size)), vector.expected);
}

INSTANTIATE_TEST_SUITE_P(Boundaries, Pbkdf2Vectors, testing::Range(std::size_t{0}, std::size(vectors)));

TEST(Pbkdf2, KnownAnswers) {
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 1)),
              "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 2)),
              "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 4096)),
              "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
}

TEST(Pbkdf2, EmbeddedNullBytesArePreserved) {
    EXPECT_EQ(Hex(crypto::Pbkdf2HmacSha256(Bytes(std::string_view("pass\0word", 9)),
                                        Bytes(std::string_view("sa\0lt", 5)), 4096, 40)),
              "89b69d0516f829893c696226650a86878c029ac13ee276509d5ae58b6466a72422433a5c04e21eb0");
}

TEST(Pbkdf2, BlockIndexExceedsOneByte) {
    const auto result = crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 2, 8193);
    ASSERT_EQ(result.size(), 8193);
    EXPECT_EQ(Hex(crypto::Sha256(result)), "8027d94251a44bc499e5137fc86ae80f13f4a3138c81593ba82ab08af4d3e9df");
}

TEST(Pbkdf2, RejectsZeroIterationsAndEmptyOutput) {
    EXPECT_THROW((void)crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 0), std::invalid_argument);
    EXPECT_THROW((void)crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 1, 0), std::invalid_argument);
}

TEST(Pbkdf2, RejectsOversizedOutputBeforeAllocation) {
    if constexpr (sizeof(std::size_t) > sizeof(std::uint32_t)) {
        const auto maximum = static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()) * 32;
        EXPECT_THROW((void)crypto::Pbkdf2HmacSha256({}, {}, 1, maximum + 1), std::length_error);
        EXPECT_THROW((void)crypto::Pbkdf2HmacSha256({}, {}, 1, std::numeric_limits<std::size_t>::max()), std::length_error);
    }
}

TEST(Pbkdf2, OutputPrefixDoesNotDependOnRequestedLength) {
    const auto full = crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 17, 129);
    for (const std::size_t size : {1, 31, 32, 33, 63, 64, 65, 127, 128, 129}) {
        const auto prefix = crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 17, size);
        EXPECT_TRUE(std::ranges::equal(prefix, std::span(full).first(size)));
    }
}

TEST(Pbkdf2, ChangingPasswordSaltOrIterationCountChangesResult) {
    const auto expected = crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 2);
    EXPECT_NE(expected, crypto::Pbkdf2HmacSha256(Bytes("Password"), Bytes("salt"), 2));
    EXPECT_NE(expected, crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("Salt"), 2));
    EXPECT_NE(expected, crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), 3));
}

TEST(Pbkdf2, ConcurrentCallsHaveIndependentState) {
    std::vector<std::future<std::vector<std::byte>>> pending;
    for (unsigned i = 0; i < 8; ++i) {
        pending.push_back(std::async(std::launch::async, [i] {
            return crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), i + 1);
        }));
    }
    for (unsigned i = 0; i < pending.size(); ++i) {
        EXPECT_EQ(pending[i].get(), crypto::Pbkdf2HmacSha256(Bytes("password"), Bytes("salt"), i + 1));
    }
}
