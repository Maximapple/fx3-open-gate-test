"""Build and Unicorn-verify FX3 7.02 ARRI LogC4/AWG4 and RED Log3G10/RWG steps.

Ported from ArcaneLantern/fx2-open-gate-test#34 (zayday2255:sdboot-stable-keysdsq):
  - LC16 / LC17 (logc4_fx3_v1):     ARRI LogC4 in place of S-Log3 (7 gamma LUT records, 903 words, line-batched)
  - AW16 / AW17 (awg4_fx3_v1):      ARRI Wide Gamut 4 in place of S-Gamut3.Cine (Table A, 39 words in 0x02a4000d)
  - LG16 / LG17 (log3g10_fx3_v1):   RED Log3G10 (v3) in place of S-Log3 (7 gamma LUT records, 903 words, line-batched)
  - RW16 / RW17 (rwg_fx3_v1):       REDWideGamutRGB in place of S-Gamut3.Cine (Table A, 39 words in 0x02a4000d)

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
100% volatile RAM-only gamma curves; Table A lives in coprocessor backup block 0x02a4000d
(RAM 0x11d8eac + 0x66a0 = 0x11df54c), so run AW17/RW17 to restore S-Gamut3.Cine if the camera
flushes 0x02a4000d before power-off.

Usage:
  python build_arri_red_curves_zv.py --fw-root /path/to/fx3_702/firmware.tar_unpacked
  python build_arri_red_curves_zv.py --verify-only
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DESIGNS = REPO / "windows/tools/modding/designs"
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_FX3 = CT6 / "helper_fx3"

CP_BASE = 0x108000
LIB_MAX = 65520

# FX3 7.02 coprocessor addresses (verified against cpapp-b.bin sha256 8e1ee4c4...)
ZV_GAMMA_ARR_ADDR = 0xF14488
ZV_GAMMA_REC_BASES = [0xC6F2F4 + i * 0x238 for i in range(7)]
ZV_GAMMA_STRIDE = 0x238
ZV_GAMMA_TAIL_LEN = 52  # 568 - 516
ZV_CODE_GUARDS_A = [(0x3ACD40, 16), (0x3ACD50, 8), (0x3ACD58, 16), (0x3ACD68, 8)]
ZV_CODE_GUARDS_B = [(0x3AC5B8, 16), (0x3AC5C8, 14)]

ZV_BK_02A4000D_RAM = 0x11D8EAC
ZV_BK_TABLE_A_OFF = 0x66A0
ZV_BK_TABLE_A_ADDR = ZV_BK_02A4000D_RAM + ZV_BK_TABLE_A_OFF  # 0x16F1094
ZV_BK_PRE_OFF = 0x6660
ZV_BK_POST_OFF = 0x673C
ZV_BK_HEAD_OFF = 0x100
ZV_BK_HEAD_MAGIC = bytes.fromhex(
    "000040008000c000000140018001c001000240028002c002000340038003c003"
)

# Camera-verified 7-segment 129-word LUT targets from ArcaneLantern/fx2-open-gate-test#34
LOGC4_RECS = [[3968, 4007, 4045, 4084, 4122, 4160, 4198, 4236, 4274, 4311, 4349, 4387, 4424, 4461, 4498, 4535, 4572, 4609, 4646, 4682, 4719, 4755, 4791, 4827, 4863, 4899, 4935, 4971, 5006, 5042, 5077, 5113, 5148, 5218, 5288, 5357, 5426, 5494, 5563, 5630, 5698, 5765, 5831, 5898, 5964, 6029, 6094, 6159, 6224, 6352, 6479, 6604, 6728, 6851, 6973, 7094, 7213, 7331, 7448, 7564, 7679, 7793, 7906, 8017, 8128, 8347, 8561, 8772, 8979, 9183, 9384, 9581, 9775, 9967, 10155, 10340, 10523, 10703, 10880, 11055, 11227, 11893, 12525, 13126, 13698, 14245, 14769, 15271, 15753, 16664, 17512, 18305, 19050, 19752, 20416, 21046, 21644, 22761, 23784, 24728, 25605, 26423, 27190, 27911, 28592, 29851, 30992, 32035, 32997, 33889, 34720, 35498, 36230, 37573, 38784, 39886, 40897, 41830, 42698, 43508, 44267, 46907, 49078, 50921, 52522, 55207, 57408, 59273, 60890], [3968, 4017, 4065, 4114, 4162, 4210, 4258, 4305, 4353, 4400, 4447, 4494, 4541, 4587, 4633, 4680, 4726, 4771, 4817, 4863, 4908, 4953, 4998, 5043, 5087, 5132, 5176, 5220, 5264, 5308, 5352, 5396, 5439, 5525, 5611, 5696, 5781, 5865, 5948, 6031, 6113, 6195, 6276, 6357, 6437, 6516, 6595, 6674, 6752, 6907, 7059, 7210, 7359, 7506, 7652, 7796, 7938, 8078, 8217, 8354, 8490, 8624, 8757, 8889, 9019, 9525, 10012, 10480, 10930, 11365, 11785, 12191, 12583, 13333, 14040, 14707, 15341, 15943, 16517, 17065, 17590, 18576, 19489, 20339, 21133, 21879, 22582, 23247, 23877, 25049, 26118, 27101, 28011, 28858, 29650, 30394, 31095, 32388, 33557, 34624, 35605, 36514, 37359, 38150, 38894, 40257, 41483, 42598, 43619, 44562, 45437, 46254, 47020, 48421, 49679, 50819, 51861, 52822, 53713, 54544, 55322, 56743, 58016, 59169, 60223, 61193, 62092, 62930, 63714], [3968, 4029, 4090, 4151, 4212, 4272, 4332, 4391, 4450, 4509, 4568, 4626, 4685, 4742, 4800, 4857, 4914, 4971, 5028, 5084, 5140, 5196, 5251, 5306, 5361, 5416, 5471, 5525, 5579, 5633, 5686, 5740, 5793, 5898, 6003, 6107, 6209, 6311, 6413, 6513, 6612, 6711, 6809, 6906, 7002, 7098, 7193, 7287, 7380, 7565, 7747, 7926, 8103, 8277, 8449, 8619, 8786, 8950, 9113, 9274, 9432, 9588, 9743, 9895, 10046, 10631, 11189, 11722, 12234, 12724, 13196, 13651, 14089, 14921, 15700, 16432, 17123, 17777, 18398, 18989, 19552, 20607, 21578, 22478, 23316, 24101, 24838, 25533, 26191, 27409, 28517, 29533, 30471, 31343, 32156, 32919, 33637, 34957, 36149, 37235, 38233, 39155, 40013, 40814, 41567, 42945, 44184, 45309, 46339, 47289, 48171, 48994, 49764, 51174, 52437, 53583, 54630, 55595, 56489, 57323, 58103, 59528, 60805, 61961, 63017, 63989, 64890, 65729, 66514], [3968, 4045, 4122, 4198, 4274, 4349, 4424, 4498, 4572, 4646, 4719, 4791, 4863, 4935, 5007, 5077, 5148, 5218, 5288, 5357, 5426, 5495, 5563, 5630, 5698, 5765, 5832, 5898, 5964, 6029, 6095, 6160, 6224, 6352, 6479, 6604, 6729, 6852, 6973, 7094, 7213, 7331, 7449, 7565, 7679, 7793, 7906, 8018, 8128, 8347, 8562, 8772, 8980, 9184, 9384, 9582, 9776, 9967, 10155, 10341, 10523, 10703, 10881, 11055, 11228, 11894, 12526, 13126, 13699, 14246, 14769, 15272, 15754, 16665, 17513, 18306, 19051, 19753, 20417, 21046, 21645, 22762, 23785, 24729, 25606, 26424, 27191, 27912, 28593, 29852, 30993, 32037, 32998, 33890, 34721, 35499, 36231, 37575, 38785, 39887, 40898, 41832, 42699, 43509, 44269, 45660, 46909, 48042, 49079, 50035, 50922, 51749, 52524, 53940, 55209, 56358, 57409, 58377, 59274, 60110, 60892, 62320, 63600, 64758, 65816, 66790, 67692, 68532, 69318], [3968, 4065, 4161, 4257, 4352, 4446, 4539, 4632, 4724, 4815, 4906, 4996, 5085, 5174, 5262, 5349, 5436, 5522, 5608, 5693, 5777, 5861, 5944, 6027, 6109, 6190, 6271, 6352, 6432, 6511, 6590, 6669, 6746, 6901, 7053, 7204, 7353, 7500, 7645, 7788, 7930, 8070, 8209, 8346, 8482, 8616, 8748, 8880, 9009, 9265, 9515, 9761, 10001, 10237, 10469, 10696, 10919, 11138, 11353, 11564, 11772, 11976, 12177, 12375, 12570, 13319, 14025, 14692, 15325, 15926, 16500, 17047, 17572, 18558, 19470, 20319, 21113, 21858, 22561, 23225, 23856, 25026, 26095, 27078, 27988, 28834, 29626, 30370, 31071, 32363, 33532, 34599, 35580, 36489, 37334, 38125, 38868, 40231, 41457, 42572, 43593, 44536, 45411, 46228, 46994, 48395, 49652, 50792, 51835, 52796, 53687, 54517, 55295, 56716, 57989, 59143, 60196, 61167, 62066, 62903, 63687, 65118, 66400, 67560, 68619, 69594, 70497, 71338, 72125], [3968, 4090, 4212, 4332, 4450, 4568, 4685, 4800, 4914, 5028, 5140, 5251, 5362, 5471, 5579, 5686, 5793, 5898, 6003, 6107, 6210, 6312, 6413, 6513, 6613, 6711, 6809, 6906, 7003, 7098, 7193, 7287, 7381, 7565, 7747, 7927, 8104, 8278, 8450, 8619, 8786, 8951, 9114, 9274, 9432, 9589, 9743, 9896, 10046, 10342, 10631, 10913, 11189, 11459, 11723, 11981, 12234, 12482, 12725, 12963, 13197, 13426, 13651, 13873, 14090, 14922, 15700, 16433, 17124, 17778, 18399, 18990, 19553, 20608, 21579, 22479, 23317, 24102, 24839, 25534, 26192, 27410, 28519, 29534, 30473, 31344, 32157, 32920, 33638, 34958, 36150, 37237, 38234, 39156, 40014, 40816, 41568, 42946, 44185, 45310, 46340, 47291, 48172, 48995, 49765, 51175, 52439, 53584, 54631, 55596, 56490, 57324, 58104, 59529, 60806, 61962, 63018, 63990, 64891, 65730, 66515, 67948, 69232, 70393, 71453, 72429, 73333, 74175, 74962], [3968, 4122, 4274, 4424, 4572, 4719, 4864, 5007, 5148, 5288, 5426, 5563, 5698, 5832, 5964, 6095, 6224, 6352, 6479, 6605, 6729, 6852, 6974, 7094, 7214, 7332, 7449, 7565, 7680, 7794, 7906, 8018, 8129, 8347, 8562, 8773, 8980, 9184, 9385, 9582, 9776, 9968, 10156, 10341, 10524, 10704, 10881, 11056, 11228, 11566, 11894, 12214, 12526, 12830, 13127, 13417, 13700, 13976, 14247, 14511, 14770, 15024, 15272, 15516, 15755, 16666, 17514, 18307, 19052, 19754, 20418, 21047, 21646, 22763, 23786, 24730, 25607, 26425, 27192, 27913, 28595, 29853, 30994, 32038, 32999, 33891, 34722, 35500, 36232, 37576, 38787, 39888, 40899, 41833, 42700, 43510, 44270, 45661, 46910, 48043, 49080, 50037, 50923, 51750, 52525, 53941, 55210, 56360, 57410, 58378, 59275, 60111, 60893, 62322, 63601, 64759, 65817, 66791, 67693, 68533, 69319, 70754, 72039, 73201, 74262, 75239, 76144, 76986, 77774]]
LOG3G10_RECS = [[3796, 3866, 3936, 4006, 4075, 4144, 4212, 4280, 4348, 4415, 4482, 4549, 4615, 4681, 4746, 4812, 4877, 4941, 5005, 5069, 5133, 5196, 5259, 5322, 5384, 5446, 5508, 5570, 5631, 5692, 5752, 5813, 5873, 5992, 6110, 6227, 6343, 6458, 6572, 6685, 6796, 6907, 7017, 7126, 7234, 7342, 7448, 7553, 7658, 7864, 8068, 8268, 8465, 8659, 8850, 9038, 9224, 9407, 9587, 9765, 9940, 10113, 10284, 10452, 10618, 10944, 11262, 11572, 11875, 12171, 12460, 12743, 13019, 13290, 13555, 13814, 14069, 14318, 14563, 14803, 15039, 15940, 16782, 17572, 18315, 19018, 19684, 20317, 20920, 22047, 23082, 24039, 24930, 25762, 26544, 27280, 27976, 29264, 30433, 31504, 32492, 33409, 34265, 35067, 35821, 37208, 38458, 39597, 40643, 41609, 42507, 43346, 44133, 45575, 46871, 48047, 49123, 50116, 51037, 51896, 52701, 55492, 57780, 59720, 61403, 64222, 66528, 68481, 70174], [3796, 3885, 3973, 4060, 4147, 4233, 4319, 4404, 4488, 4572, 4656, 4739, 4821, 4903, 4984, 5065, 5145, 5225, 5304, 5383, 5461, 5539, 5616, 5693, 5770, 5845, 5921, 5996, 6071, 6145, 6219, 6292, 6365, 6509, 6652, 6794, 6934, 7072, 7209, 7344, 7478, 7611, 7742, 7872, 8000, 8128, 8254, 8378, 8502, 8746, 8985, 9219, 9450, 9676, 9898, 10117, 10332, 10543, 10751, 10956, 11157, 11355, 11550, 11742, 11932, 12662, 13353, 14009, 14632, 15226, 15794, 16338, 16859, 17842, 18755, 19607, 20405, 21156, 21866, 22538, 23176, 24365, 25451, 26453, 27382, 28247, 29058, 29820, 30539, 31866, 33068, 34166, 35177, 36114, 36987, 37804, 38571, 39980, 41249, 42403, 43461, 44438, 45346, 46193, 46988, 48442, 49747, 50931, 52014, 53013, 53939, 54802, 55611, 57089, 58413, 59612, 60709, 61718, 62654, 63526, 64341, 65831, 67165, 68373, 69476, 70491, 71431, 72307, 73127], [3796, 3908, 4018, 4128, 4236, 4344, 4451, 4557, 4662, 4766, 4869, 4972, 5073, 5174, 5274, 5374, 5472, 5570, 5667, 5764, 5859, 5954, 6048, 6142, 6234, 6327, 6418, 6509, 6599, 6689, 6778, 6866, 6954, 7127, 7299, 7468, 7634, 7799, 7962, 8122, 8281, 8437, 8592, 8745, 8896, 9045, 9193, 9338, 9483, 9766, 10044, 10315, 10581, 10841, 11096, 11347, 11592, 11833, 12069, 12301, 12529, 12753, 12973, 13189, 13402, 14218, 14986, 15710, 16395, 17046, 17664, 18254, 18818, 19876, 20854, 21761, 22608, 23403, 24151, 24857, 25526, 26768, 27899, 28939, 29900, 30793, 31628, 32412, 33150, 34510, 35738, 36859, 37889, 38842, 39728, 40557, 41336, 42763, 44047, 45213, 46281, 47267, 48182, 49036, 49836, 51300, 52613, 53803, 54892, 55895, 56825, 57692, 58503, 59986, 61314, 62517, 63616, 64628, 65566, 66439, 67256, 68749, 70085, 71294, 72398, 73415, 74356, 75233, 76053], [3796, 3936, 4075, 4212, 4348, 4482, 4615, 4747, 4877, 5006, 5133, 5259, 5384, 5508, 5631, 5752, 5873, 5992, 6110, 6227, 6343, 6458, 6572, 6685, 6797, 6908, 7018, 7127, 7235, 7342, 7448, 7554, 7658, 7865, 8068, 8268, 8465, 8659, 8850, 9039, 9224, 9407, 9587, 9765, 9940, 10113, 10284, 10452, 10619, 10945, 11263, 11573, 11876, 12171, 12461, 12743, 13020, 13290, 13555, 13815, 14070, 14319, 14564, 14804, 15040, 15941, 16783, 17573, 18316, 19019, 19685, 20318, 20921, 22048, 23083, 24040, 24931, 25763, 26545, 27281, 27977, 29265, 30434, 31505, 32494, 33411, 34266, 35068, 35822, 37209, 38460, 39598, 40644, 41610, 42508, 43347, 44134, 45577, 46872, 48048, 49125, 50118, 51039, 51898, 52702, 54174, 55493, 56689, 57782, 58788, 59721, 60591, 61405, 62891, 64223, 65428, 66530, 67543, 68482, 69357, 70176, 71670, 73008, 74218, 75324, 76341, 77283, 78160, 78981], [3796, 3972, 4146, 4318, 4487, 4654, 4819, 4982, 5142, 5301, 5458, 5613, 5766, 5917, 6066, 6214, 6360, 6504, 6647, 6788, 6928, 7066, 7202, 7337, 7471, 7603, 7734, 7864, 7992, 8120, 8245, 8370, 8493, 8737, 8975, 9210, 9440, 9666, 9888, 10106, 10321, 10532, 10739, 10944, 11145, 11343, 11538, 11729, 11919, 12289, 12648, 12998, 13339, 13670, 13993, 14309, 14616, 14916, 15210, 15497, 15777, 16052, 16320, 16584, 16841, 17824, 18736, 19587, 20385, 21135, 21844, 22516, 23154, 24342, 25429, 26430, 27358, 28223, 29034, 29796, 30514, 31841, 33043, 34141, 35152, 36088, 36961, 37777, 38545, 39954, 41223, 42377, 43435, 44412, 45319, 46166, 46960, 48415, 49720, 50904, 51987, 52986, 53911, 54775, 55583, 57061, 58385, 59585, 60681, 61691, 62626, 63498, 64314, 65803, 67137, 68345, 69448, 70463, 71404, 72279, 73099, 74595, 75934, 77145, 78252, 79270, 80212, 81090, 81912], [3796, 4018, 4236, 4451, 4662, 4869, 5074, 5275, 5473, 5667, 5859, 6048, 6235, 6418, 6599, 6778, 6954, 7128, 7299, 7468, 7635, 7799, 7962, 8123, 8281, 8438, 8592, 8745, 8896, 9045, 9193, 9339, 9483, 9767, 10044, 10316, 10581, 10842, 11097, 11347, 11593, 11833, 12070, 12302, 12530, 12753, 12973, 13190, 13402, 13817, 14219, 14609, 14987, 15354, 15711, 16058, 16396, 16725, 17046, 17360, 17665, 17964, 18255, 18540, 18819, 19877, 20854, 21762, 22609, 23404, 24152, 24858, 25527, 26769, 27901, 28940, 29901, 30794, 31629, 32413, 33151, 34511, 35739, 36860, 37890, 38843, 39730, 40559, 41337, 42765, 44048, 45214, 46283, 47268, 48183, 49037, 49837, 51301, 52614, 53805, 54893, 55896, 56826, 57693, 58504, 59987, 61315, 62518, 63617, 64629, 65567, 66440, 67257, 68750, 70086, 71295, 72400, 73416, 74357, 75234, 76054, 77551, 78891, 80104, 81211, 82229, 83173, 84051, 84873], [3796, 4075, 4348, 4615, 4877, 5133, 5385, 5631, 5873, 6110, 6343, 6572, 6797, 7018, 7235, 7449, 7659, 7865, 8068, 8269, 8466, 8660, 8851, 9039, 9225, 9408, 9588, 9766, 9941, 10114, 10285, 10453, 10619, 10945, 11263, 11573, 11876, 12172, 12461, 12744, 13020, 13291, 13556, 13816, 14070, 14320, 14565, 14805, 15040, 15499, 15942, 16370, 16784, 17185, 17574, 17951, 18317, 18673, 19020, 19357, 19686, 20006, 20319, 20624, 20922, 22049, 23084, 24041, 24932, 25764, 26546, 27282, 27978, 29266, 30435, 31507, 32495, 33412, 34267, 35069, 35823, 37210, 38461, 39600, 40645, 41611, 42509, 43348, 44136, 45578, 46873, 48049, 49126, 50119, 51040, 51899, 52704, 54175, 55495, 56690, 57783, 58790, 59723, 60592, 61406, 62893, 64224, 65430, 66531, 67545, 68484, 69358, 70177, 71671, 73009, 74219, 75325, 76342, 77284, 78162, 78983, 80481, 81822, 83035, 84142, 85161, 86105, 86984, 87806]]


def _matmul(A, B):
    return [[sum(A[i][k] * B[k][j] for k in range(3)) for j in range(3)] for i in range(3)]


def _matinv(M):
    a, b, c = M[0]
    d, e, f = M[1]
    g, h, i = M[2]
    det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
    return [
        [(e * i - f * h) / det, (c * h - b * i) / det, (b * f - c * e) / det],
        [(f * g - d * i) / det, (a * i - c * g) / det, (c * d - a * f) / det],
        [(d * h - e * g) / det, (b * g - a * h) / det, (a * e - b * d) / det],
    ]


def _rgb_to_xyz(r, g, b, w=(0.3127, 0.3290)):
    xy2X = lambda xy: [xy[0] / xy[1], 1.0, (1.0 - xy[0] - xy[1]) / xy[1]]
    Xr, Xg, Xb, W = xy2X(r), xy2X(g), xy2X(b), xy2X(w)
    M = [[Xr[i], Xg[i], Xb[i]] for i in range(3)]
    inv = _matinv(M)
    S = [sum(inv[i][j] * W[j] for j in range(3)) for i in range(3)]
    return [[M[i][j] * S[j] for j in range(3)] for i in range(3)]


def _sg3cine_to_target(target_primaries):
    m_sg3c = _rgb_to_xyz((0.766, 0.275), (0.225, 0.800), (0.089, -0.087))
    m_tgt = _rgb_to_xyz(*target_primaries)
    return _matmul(_matinv(m_tgt), m_sg3c)


T_SG3C_TO_AWG4 = _sg3cine_to_target(((0.7347, 0.2653), (0.1424, 0.8576), (0.0991, -0.0308)))
T_SG3C_TO_RWG = _sg3cine_to_target(((0.780308, 0.304253), (0.121595, 1.493994), (0.095612, -0.084589)))


def transform_wb_row_q10(vec6, T):
    m01, m02, m10, m12, m20, m21 = vec6
    ms = [
        [(1024 + m01 + m02) / 1024.0, -m01 / 1024.0, -m02 / 1024.0],
        [-m10 / 1024.0, (1024 + m10 + m12) / 1024.0, -m12 / 1024.0],
        [-m20 / 1024.0, -m21 / 1024.0, (1024 + m20 + m21) / 1024.0],
    ]
    mt = _matmul(T, ms)
    return [
        int(round(-1024.0 * mt[0][1])),
        int(round(-1024.0 * mt[0][2])),
        int(round(-1024.0 * mt[1][0])),
        int(round(-1024.0 * mt[1][2])),
        int(round(-1024.0 * mt[2][0])),
        int(round(-1024.0 * mt[2][1])),
    ]


def write_lf(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf8", newline="\n") as f:
        f.write(text)


def find_backup_block(fw_root: Path) -> bytes:
    bk_dir = fw_root / "0110_backup"
    bins = sorted(bk_dir.rglob("*.bin"))
    assert bins, f"No backup .bin files under {bk_dir}"
    blocks = []
    for b in bins:
        data = b.read_bytes()
        idx = data.find(ZV_BK_HEAD_MAGIC)
        if idx < 0:
            continue
        assert idx >= ZV_BK_HEAD_OFF, f"Backup head magic offset too small in {b.name}"
        blk = data[idx - ZV_BK_HEAD_OFF : idx - ZV_BK_HEAD_OFF + 0x7000]
        assert len(blk) == 0x7000
        blocks.append(blk)
    assert blocks, f"No backup block containing head magic under {bk_dir}"
    assert all(blk == blocks[0] for blk in blocks), "Region backup binaries differ in 0x02a4000d"
    return blocks[0]


def build_gamma_design(cpapp: bytes, cp_sha: str, name: str, label: str, target_recs) -> dict:
    arr_off = ZV_GAMMA_ARR_ADDR - CP_BASE
    ptrs = list(struct.unpack_from("<7I", cpapp, arr_off))
    assert ptrs == ZV_GAMMA_REC_BASES, f"Unexpected gamma ptr array: {[hex(x) for x in ptrs]}"

    sites = []
    for rec_idx, base in enumerate(ZV_GAMMA_REC_BASES):
        off = base - CP_BASE
        for w_idx in range(129):
            a = base + w_idx * 4
            old_b = cpapp[off + w_idx * 4 : off + w_idx * 4 + 4]
            new_b = struct.pack("<I", target_recs[rec_idx][w_idx])
            assert old_b != new_b, f"{name}: word {rec_idx}:{w_idx} unchanged"
            sites.append({
                "ram_address": f"0x{a:x}",
                "old": old_b.hex(),
                "new": new_b.hex(),
            })

    guards = [
        {"ram_address": f"0x{ZV_GAMMA_ARR_ADDR:x}", "bytes": cpapp[arr_off : arr_off + 16].hex()},
        {"ram_address": f"0x{ZV_GAMMA_ARR_ADDR + 16:x}", "bytes": cpapp[arr_off + 16 : arr_off + 28].hex()},
    ]
    for ga, gl in ZV_CODE_GUARDS_A + ZV_CODE_GUARDS_B:
        go = ga - CP_BASE
        guards.append({"ram_address": f"0x{ga:x}", "bytes": cpapp[go : go + gl].hex()})
    for base in ZV_GAMMA_REC_BASES:
        tail_base = base + 516
        to = tail_base - CP_BASE
        for chunk_off, chunk_len in ((0, 16), (16, 16), (32, 16), (48, 4)):
            guards.append({
                "ram_address": f"0x{tail_base + chunk_off:x}",
                "bytes": cpapp[to + chunk_off : to + chunk_off + chunk_len].hex(),
            })

    return {
        "schema": "ram_words_v1",
        "kind": "ram_words",
        "build": "fx3_702",
        "name": name,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "description": label,
        "artifact_sha256": cp_sha,
        "sites": sites,
        "guards": guards,
    }


def build_gamut_design(blk: bytes, name: str, label: str, T_mat) -> dict:
    stock_raw = blk[ZV_BK_TABLE_A_OFF : ZV_BK_TABLE_A_OFF + 156]
    stock_rows = [list(struct.unpack("<6h", stock_raw[i * 12 : (i + 1) * 12])) for i in range(13)]
    new_rows = [transform_wb_row_q10(r, T_mat) for r in stock_rows]
    new_raw = b"".join(struct.pack("<6h", *r) for r in new_rows)
    assert len(new_raw) == 156

    sites = []
    for w_idx in range(39):
        a = ZV_BK_TABLE_A_ADDR + w_idx * 4
        old_b = stock_raw[w_idx * 4 : w_idx * 4 + 4]
        new_b = new_raw[w_idx * 4 : w_idx * 4 + 4]
        assert old_b != new_b, f"{name}: word {w_idx} unchanged"
        sites.append({
            "ram_address": f"0x{a:x}",
            "old": old_b.hex(),
            "new": new_b.hex(),
        })

    guards = [
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_PRE_OFF:x}", "bytes": blk[ZV_BK_PRE_OFF : ZV_BK_PRE_OFF + 16].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_PRE_OFF + 16:x}", "bytes": blk[ZV_BK_PRE_OFF + 16 : ZV_BK_PRE_OFF + 32].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_PRE_OFF + 32:x}", "bytes": blk[ZV_BK_PRE_OFF + 32 : ZV_BK_PRE_OFF + 48].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_PRE_OFF + 48:x}", "bytes": blk[ZV_BK_PRE_OFF + 48 : ZV_BK_PRE_OFF + 52].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_POST_OFF:x}", "bytes": blk[ZV_BK_POST_OFF : ZV_BK_POST_OFF + 16].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_HEAD_OFF:x}", "bytes": blk[ZV_BK_HEAD_OFF : ZV_BK_HEAD_OFF + 16].hex()},
        {"ram_address": f"0x{ZV_BK_02A4000D_RAM + ZV_BK_HEAD_OFF + 16:x}", "bytes": blk[ZV_BK_HEAD_OFF + 16 : ZV_BK_HEAD_OFF + 32].hex()},
    ]

    return {
        "schema": "ram_words_v1",
        "kind": "ram_words",
        "build": "fx3_702",
        "name": name,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "description": label,
        "backup_block": "0x02a4000d",
        "backup_ram_base": f"0x{ZV_BK_02A4000D_RAM:x}",
        "sites": sites,
        "guards": guards,
    }


def write_words_header(design: dict, out_path: Path):
    hx = lambda b: ", ".join(f"0x{x:02x}" for x in b)
    name = design["name"]
    sites = [(int(s["ram_address"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in design["sites"]]
    guards = [(int(g["ram_address"], 16), bytes.fromhex(g["bytes"])) for g in design["guards"]]
    assert sites and all(len(o) == len(n) == 4 and o != n and a % 4 == 0 for a, o, n in sites)
    assert guards and all(0 < len(b) <= 16 for _, b in guards)
    assert not any(a < sa + 4 and sa < a + len(b) for a, b in guards for sa, _, _ in sites)
    lines = [
        f"/* Generated by contrib/fx3/arri_red_curves/build_arri_red_curves_fx3.py from {name}.json (FX3 7.02). Do not edit. */",
        f"/* {len(sites)} site(s), {len(guards)} guard(s). */",
        f'#define WORDS_DESIGN "{name}"',
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct ram_word ram_words[] = {",
    ]
    lines += [f"    {{ 0x{a:x}, {{ {hx(o)} }}, {{ {hx(n)} }} }}," for a, o, n in sites]
    lines += [
        "};",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_guard ram_guards[] = {",
    ]
    pad = b"\x00"
    lines += [f"    {{ 0x{a:x}, {len(b)}, {{ {hx(b.ljust(16, pad))} }} }}," for a, b in guards]
    lines += ["};"]
    write_lf(out_path, "\n".join(lines) + "\n")


def compile_so(libsencore: Path, header_name: str, level: int, out_so: Path, line_batch: bool):
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding",
        "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s",
        "-Wl,-z,max-page-size=4096",
        f"-DLEVEL={level}",
        f'-DWORDS_H="{header_name}"',
    ]
    if line_batch:
        cmd.append("-DLINE_BATCH")
    cmd += [str(HELPER / "readcheck.c"), str(libsencore), "-o", str(out_so)]
    subprocess.run(cmd, check=True, cwd=str(HELPER))


def audit_elf(path: Path):
    elf = path.read_bytes()
    assert len(elf) <= LIB_MAX, f"{path.name}: {len(elf)} > {LIB_MAX}"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff in loads if pva <= va < pva + pfsz)
    cstr = lambda o: elf[o : elf.index(b"\x00", o)].decode("ascii")
    dyns = []
    for o in range(dyn_ph[2], dyn_ph[2] + dyn_ph[1], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        dyns.append((t, v))
    dmap = dict(dyns)
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    needed = [cstr(strtab + v) for t, v in dyns if t == 1]
    assert needed == ["libsencore.so"], f"{path.name}: DT_NEEDED={needed}"
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms = {}
    undef = set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, f"{path.name}: {undef}"
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "ctor": dmap[25], "syms": syms, "relas": relas, "needed": needed}


class CoprocModel:
    def __init__(self, designs):
        self.pages = {}
        for d in designs:
            for s in d["sites"]:
                self.write(int(s["ram_address"], 16), bytes.fromhex(s["old"]))
            for g in d["guards"]:
                self.write(int(g["ram_address"], 16), bytes.fromhex(g["bytes"]))

    def page(self, addr):
        p = addr & ~0xFFF
        if p not in self.pages:
            self.pages[p] = bytearray(4096)
        return self.pages[p]

    def read(self, addr, n):
        return bytes(self.page(addr + k)[(addr + k) & 0xFFF] for k in range(n))

    def write(self, addr, data):
        for k, v in enumerate(data):
            self.page(addr + k)[(addr + k) & 0xFFF] = v

    def snapshot(self):
        return {a: bytes(p) for a, p in self.pages.items()}

    def restore(self, snap):
        self.pages = {a: bytearray(p) for a, p in snap.items()}


def run_so_in_unicorn(so_path: Path, model: CoprocModel, allowed: dict, lose_write: int = 0):
    info = audit_elf(so_path)
    elf = info["bytes"]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, sz in ((SOB, 0x200000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, sz)
    for pva, pfsz, _, poff in info["loads"]:
        mu.mem_write(SOB + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in info["relas"]:
        val = (SOB + r_add) if r_type == 1027 else stubs[info["syms"][r_sym]]
        mu.mem_write(SOB + r_off, struct.pack("<Q", val))

    st = {"out": bytearray(), "alloc": 0, "n_reads": 0, "n_writes": 0, "bad": None}
    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

    def ret(v):
        mu.reg_write(X(0), v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(A.UC_ARM64_REG_PC, mu.reg_read(A.UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(X(1)), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(X(i)) & 0xFFFFFFFF if i in (0, 3) else mu.reg_read(X(i)) for i in range(4))
        cp = src if d == 0 else dst
        if d not in (0, 1) or (dst if d == 0 else src) != PHYS or (cp & 63) or (n & 63) or not (0 < n <= 4096) or cp < 0x108000 or cp + n > 0x10000000:
            st["bad"] = f"invalid dma d={d} src={src:#x} dst={dst:#x} n={n}"
            mu.emu_stop()
            return
        if d == 0:
            st["n_reads"] += 1
            mu.mem_write(BUF, model.read(cp, n))
        else:
            data = bytes(mu.mem_read(BUF, n))
            now = model.read(cp, n)
            for k in range(n):
                if data[k] != now[k] and data[k] not in allowed.get(cp + k, ()):
                    st["bad"] = f"disallowed write at {cp + k:#x}: {data[k]:#x}"
                    mu.emu_stop()
                    return
            st["n_writes"] += 1
            if st["n_writes"] != lose_write:
                model.write(cp, data)
        ret(0)

    for fn, a in ((on_alloc, STUB), (on_free, STUB + 16), (on_dma, STUB + 32)):
        mu.hook_add(UC_HOOK_CODE, fn, begin=a, end=a + 3)

    def on_svc(*_):
        nr = mu.reg_read(X(8))
        a = [mu.reg_read(X(i)) for i in range(6)]
        r = 0
        if nr == 56:
            p = bytearray()
            while (c := mu.mem_read(a[1] + len(p), 1)[0]):
                p.append(c)
            ps = p.decode("utf8", "replace")
            if ps == "/tmp_wbshd/readcheck_result.txt":
                r = 10
            elif ps == "/dev/mem":
                r = 11
            elif ps.startswith(("/proc/", "/sys/")):
                r = -2
            else:
                st["bad"] = f"unexpected open {ps!r}"
                mu.emu_stop()
                return
        elif nr == 64:
            if a[0] != 10:
                st["bad"] = f"write to non-result fd {a[0]}"
                mu.emu_stop()
                return
            st["out"] += mu.mem_read(a[1], a[2])
            r = a[2]
        elif nr == 222:
            if a[4] != 11 or a[2] != 3:
                st["bad"] = f"unexpected mmap fd={a[4]} prot={a[2]}"
                mu.emu_stop()
                return
            r = BUF
        elif nr not in (57, 175, 215):
            st["bad"] = f"unexpected syscall {nr}"
            mu.emu_stop()
            return
        mu.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    ctor = struct.unpack("<Q", mu.mem_read(SOB + info["ctor"], 8))[0]
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["bad"] is None, st["bad"]
    assert st["alloc"] == 0, "DMM buffer leaked"
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
    return st["out"].decode("utf8", "replace"), st


def verify_all_in_unicorn():
    specs = [
        ("logc4_fx3_v1", "LC16", "LC17", "log3g10_fx3_v1", "LG16"),
        ("awg4_fx3_v1", "AW16", "AW17", "rwg_fx3_v1", "RW16"),
        ("log3g10_fx3_v1", "LG16", "LG17", "logc4_fx3_v1", "LC16"),
        ("rwg_fx3_v1", "RW16", "RW17", "awg4_fx3_v1", "AW16"),
    ]
    designs = {name: json.loads((DESIGNS / f"{name}.json").read_text()) for name, *_ in specs}
    passed = 0
    results = {}

    def allowed_of(d):
        al = {}
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            for k, (o, n) in enumerate(zip(bytes.fromhex(s["old"]), bytes.fromhex(s["new"]))):
                al[a + k] = (o, n)
        return al

    def state_of(model, al):
        vals = [(model.read(a, 1)[0], pr) for a, pr in al.items()]
        if all(v == pr[0] for v, pr in vals):
            return "stock"
        if all(v == pr[1] for v, pr in vals):
            return "new"
        return "mixed"

    for name, s_app, s_undo, other_name, s_other in specs:
        d = designs[name]
        al = allowed_of(d)
        p_app = HELPER_FX3 / f"libJit_fx3_{s_app}.so"
        p_undo = HELPER_FX3 / f"libJit_fx3_{s_undo}.so"
        p_other = HELPER_FX3 / f"libJit_fx3_{s_other}.so"

        model = CoprocModel(designs.values())
        snap0 = model.snapshot()

        # 1. Apply on stock
        txt, st = run_so_in_unicorn(p_app, model, al)
        assert "DONE: every site holds the target bytes (apply)" in txt and state_of(model, al) == "new"
        passed += 1

        # 2. Re-apply idempotent
        txt, st2 = run_so_in_unicorn(p_app, model, al)
        assert "NOTHING TO DO" in txt and st2["n_writes"] == 0
        passed += 1

        # 3. Mutual exclusion against competing look
        txt, st3 = run_so_in_unicorn(p_other, model, {})
        assert "nothing is written" in txt and st3["n_writes"] == 0 and state_of(model, al) == "new"
        passed += 1

        # 4. Putback to stock bit-for-bit
        txt, st4 = run_so_in_unicorn(p_undo, model, al)
        assert "DONE: every site holds the target bytes (put back)" in txt and model.snapshot() == snap0
        passed += 1

        # 5. Re-putback idempotent
        txt, st5 = run_so_in_unicorn(p_undo, model, al)
        assert "NOTHING TO DO" in txt and st5["n_writes"] == 0
        passed += 1

        # 6. Guard tamper (check every guard)
        for g in d["guards"]:
            model.restore(snap0)
            ga = int(g["ram_address"], 16)
            model.write(ga, bytes([model.read(ga, 1)[0] ^ 1]))
            txt, stg = run_so_in_unicorn(p_app, model, al)
            assert "nothing is written" in txt and stg["n_writes"] == 0
        passed += 1

        # 7. Site tamper
        model.restore(snap0)
        a0 = int(d["sites"][0]["ram_address"], 16)
        model.write(a0, b"\x5a")
        txt, sts = run_so_in_unicorn(p_app, model, al)
        assert "nothing is written" in txt and sts["n_writes"] == 0
        passed += 1

        # 8. Rollback on lost line write (1st, middle, last)
        n_w = st["n_writes"]
        for lose in sorted({1, max(1, n_w // 2), n_w}):
            model.restore(snap0)
            txt, strb = run_so_in_unicorn(p_app, model, al, lose_write=lose)
            assert "NOT DONE" in txt and model.snapshot() == snap0
        passed += 1

        results[s_app] = {
            "apply_size": p_app.stat().st_size,
            "undo_size": p_undo.stat().st_size,
            "apply_sha256": hashlib.sha256(p_app.read_bytes()).hexdigest(),
            "undo_sha256": hashlib.sha256(p_undo.read_bytes()).hexdigest(),
            "sites": len(d["sites"]),
            "guards": len(d["guards"]),
            "dma_reads": st["n_reads"],
            "dma_writes": st["n_writes"],
        }

    return {"passed_checks": passed, "steps": results}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fw-root", type=Path, default=Path(os.environ["FX3_FW_ROOT"]) if os.environ.get("FX3_FW_ROOT") else None)
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()

    if not args.verify_only:
        if not args.fw_root:
            raise SystemExit("Pass --fw-root /path/to/firmware.tar_unpacked or --verify-only")
        cpapp = next(args.fw_root.rglob("cpapp-b.bin")).read_bytes()
        cp_sha = hashlib.sha256(cpapp).hexdigest()
        libsencore = next(args.fw_root.rglob("libsencore.so"))
        bk_blk = find_backup_block(args.fw_root)

        built_specs = [
            ("logc4_fx3_v1", "LC16", "LC17", True,
             build_gamma_design(cpapp, cp_sha, "logc4_fx3_v1", "ARRI LogC4 in place of S-Log3 (7 gamma records, 903 words, line-batched)", LOGC4_RECS)),
            ("awg4_fx3_v1", "AW16", "AW17", False,
             build_gamut_design(bk_blk, "awg4_fx3_v1", "ARRI Wide Gamut 4 in place of S-Gamut3.Cine (Table A, 39 words in 0x02a4000d)", T_SG3C_TO_AWG4)),
            ("log3g10_fx3_v1", "LG16", "LG17", True,
             build_gamma_design(cpapp, cp_sha, "log3g10_fx3_v1", "RED Log3G10 (v3) in place of S-Log3 (7 gamma records, 903 words, line-batched)", LOG3G10_RECS)),
            ("rwg_fx3_v1", "RW16", "RW17", False,
             build_gamut_design(bk_blk, "rwg_fx3_v1", "REDWideGamutRGB in place of S-Gamut3.Cine (Table A, 39 words in 0x02a4000d)", T_SG3C_TO_RWG)),
        ]

        for name, s_app, s_undo, batch, d in built_specs:
            write_lf(DESIGNS / f"{name}.json", json.dumps(d, indent=2) + "\n")
            hdr_name = f"expected_words_{name}.h"
            write_words_header(d, HELPER / hdr_name)
            compile_so(libsencore, hdr_name, 16, HELPER_FX3 / f"libJit_fx3_{s_app}.so", batch)
            compile_so(libsencore, hdr_name, 17, HELPER_FX3 / f"libJit_fx3_{s_undo}.so", batch)

    summary = verify_all_in_unicorn()
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
