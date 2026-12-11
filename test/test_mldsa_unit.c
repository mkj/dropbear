/*
 * Unit, KAT, boundary, and negative tests for composite ML-DSA signatures
 * and supporting libcrux / Ed25519 / ECDSA / OpenSSH key helpers.
 */

#include "includes.h"
#include "session.h"
#include "dbutil.h"
#include "buffer.h"
#include "bignum.h"
#include "crypto_desc.h"
#include "dbrandom.h"
#include "signkey.h"
#include "signkey_ossh.h"
#include "keyimport.h"
#include "gensignkey.h"
#include "algo.h"
#include "mlkem768.h"
#include "mldsa.h"
#include "compsig.h"
#include "compsig_mldsa44_ed25519.h"
#include "compsig_mldsa87_p384.h"
#include "curve25519.h"
#include "gened25519.h"
#include "ecc.h"
#include "ecdsa.h"
#include "agentfwd.h"

/* Satisfy common-algo.o extern ses without linking main server/client loops. */
struct sshsession ses;

static int tests_run = 0;

#define ASSERT_TRUE(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: assertion failed: %s\n", \
			__FILE__, __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

#define ASSERT_EQ(a, b) do { \
	long long _va = (long long)(a); \
	long long _vb = (long long)(b); \
	if (_va != _vb) { \
		fprintf(stderr, "FAIL %s:%d: expected %lld == %lld (%s == %s)\n", \
			__FILE__, __LINE__, _va, _vb, #a, #b); \
		exit(1); \
	} \
} while (0)

#if DROPBEAR_MLDSA44_ED25519
static const char B64_RFC44_SSH_PK[] =
	"AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAFlplaQIgVuYEA04nN9VXyMWK4XDhRhna"
	"GaWO6FqoCtiDr5rL89omEFSIf811XxbbHpKBJzROqBqKfbPgsrMRZjBdHeRn5Oi4pK7b"
	"shdjBkXm7yCqPfMC50PkzKI5CFTsw13ikA4UmJuBupSxXDzhEchHLCybpQPBdr++Tr4N"
	"Kh0cEaDi9GFlDdzLsDP/1d9Dh1N57rHOCPLi/7tjmqPYrCzFspEADbBkKBfwNgPRajzM"
	"l8FnQB8qQfMzK5tiO6jKEb+fd0C5UhwOYe4NXLazpqGtsV82Z0IC1DrQvHXNvePyHT/h"
	"OASYQQKM7D8MUSs954UFZPYFqvQrh1JyRl+87cFioQGOjfn3tt2uhYpMqzyRyeaywjwq"
	"8tyJC4ZAGuTTfDqXr76QdvTB4lKX42llgyIIdBwc4DBjugWYEiVR/PxGmzwyIBSM9PgX"
	"PAW+ijfEkyqayX0cPQRFaqi6JKxhg0iWADGTssEK8ofZwz4N711co7LRNSqfcRFb+QT9"
	"v3aAQS/VZsxyTybLHLpACDsq9qDCctewHEKZpVazOFRkTZlTIsp/YBd9avMTFWIgaxRj"
	"nuKiaLpMek0Hlx9BdvSQM9b7zFlIMGw11HBBtg/R22UfK+x2zNqSZeS3ZN6fylfum2YA"
	"m7IrNzn4car8g64DfQ6AMZHePK4eql5d5n8iShRAFTRg8jGv6pkaQBM1OaPcWMba1eDi"
	"cN5pyCaYgwrhYy2yVN3uTOF4/Z1pxZ8XQ3Dx6zkA79f4P7dNhjGdYnlBH1wAnwTdGeP4"
	"epk3aF3jR/JJjRx0MxevLEYKN3DrSE580KWTmGEMM9UQcPz9sJ/+VgNkgRKGRXhw001q"
	"8vAzEhriL8mFnZhBaCNvGTbckPTH4ri3qWHbiDpztzjqKg7/bmZflQ7N7y3eX8wWSZ0g"
	"0Yh9KDJqwsIc7maoD20LxQRCr2dQZJ8mNOjsr+NonCDPBA4usp9i16WU1bBwRb81p+K6"
	"MWrax+wG+m2eBn/n/tkXBYYy1r0fBfiTizFQY6bna0HSzXqHkwwmDYc20ZGo77JE4bBl"
	"agKFQ12W74bSe7HwP28DxtvWKW56Is6lMuqZVkg8GQMW4Iz3hX9SKBe6/tw06PegPDbp"
	"/RfFAxzq9vcb5FU9kshMdnvTAY6I7OjgVGR8FXN4iZARzU5+BBQa4QblkxDUyiPLSjSS"
	"AX3oKkWmu9S9LxmrhsHgd2KOqbZL19EoZrx+eQyseaLjDuF569Da6V133Nqej46CPTZN"
	"p6ojwNSAjPY2ai1D0hZ8GQpTaeTRRiVcFUps4UHRCsUbBSTC5RJLVoGqj0eORAhib4xp"
	"7DGlKf7s1j88ZH1OgOw/rIbFMsyKSQsKKmI22Bo3FW2iVL/SoPGOKDupMQJvolkieVqK"
	"0DjUxsfDLf/VpkrM6fH3FIiw6Dz7vSz3CfUIQ0gDfQi/w08WWCP706VHeDwX1rscAvn2"
	"Cc6/q3TbP9bMYoEvS04p5LPGeHtvX/PVyfv9JNqAbrRVmtuTAd1rQhiPNHK5JH5feweb"
	"lxNOsluNH5iJ2tH70R/3LcbL6jiHS9DfoxzHPnX3arWpVF1ZZ4aZivePAOX8B9J7zbxd"
	"hhdU1eUNFt+sEuGyA6VsTsHf8fZeXpbPwy1OBRMmNiJ3wG+VQC7guTMjnhs7kljuWlhZ"
	"1MlsnGroX7y51x2l78r3ntwiXkpyfpOBiDezTHPu8kYMNkLaZWeo4bygR04SD75Gmjwk"
	"YGAXKSvL2XMqT8iCO8wQRrKneIeBgmQKojolj5EQlQIYptCzHjq0kVVout5a";

static const char B64_RFC44_SSH_SK[] =
	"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"
	"7Kww+vHdm0+hfWg=";

static const char B64_RFC44_SSH_SIG[] =
	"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"
	"iLYmqqRsg8TYKZQN";
#endif

#if DROPBEAR_MLDSA87_P384
static const char B64_RFC87_SSH_PK[] =
	"AAAAEHNzaC1tbGRzYTg3LXAzODQAAAqFVJ3mQ7kwpzVTIf9jMh3pRI1y+baUMFVfm9cz"
	"HDJ/yqV9m797G/ARvNXDFf+s1sZr5vEMhaY4fPbVXErwqUhvwkgQ26sK5+0r6v21Kz5/"
	"CvX4p00ntTPYzzcbh2kR08aox5AvNC2nU/zNim2GJ7dy6y75zFyXDKXmz0gROmYWWupo"
	"1CjTYvWWApv2tRP5eC0xb12hUkjJNFiPQzFc/3OFFGox2mig79NSwHsd98nHZmXTZs1I"
	"oTyVnWRG8q1qmXaq/6RfhWOG+2+YHEAVUDOFUZBXpM4gMjmuzBx11LiU6MuUXD7b5myj"
	"gTvU55mCiHae8oBpwjbzzc/J02SjCwn1B5Ko7mrzEwthJMKAOgQ6D0LXPOEt+1RenhqR"
	"dDt3fvp1buHdVmUwhj9IQfZ0yJExugF4w4ORlNWrzMwgO3XhwSbTgzko/3jeqejnVfi/"
	"OBBSLHEq1ohW7s14w7JWog/03njtIFLvO3HsoD3LRZDzAmnphP7iN6NI2q6ovs0Kthxa"
	"qGLA8b303lq5RA5YDlqAG7/2T+yRUFZCkMQFGuhipdE+VB6Y3BDAEi6vwdrFIwz+1y8y"
	"k1PmaJNOczY+/yl4Mh2iosRpbjPEoQbBZG4KgCJb4xpIw1QkVt1stCLLf7dmEGugdyTT"
	"rCTLWhRHnAM2rteNGje8sTWzDeO6jELRaBScZYHaH2gBo1AGYvd0AlJRWaNZiBKiUJZS"
	"zjuRDSP7E5pqvELAKuFyAhe9FA3rwts1B/A+cPkj1uXvRi1TIj4ZX0uEOAzseYafRfWS"
	"Zbc+i5c7hqcgwFxToHT1PdxtpHGSeVDAFEk4tTYQrBaiDavl1ht7NrlkTAWskfalEF3o"
	"ku01od35jfqt0wKArGOLILB3/pw57B/hYWskJIakTPLQ+hnwiyKLsk5Q2f01N3MOH/Mc"
	"2PNew8EnhlMOcy9D4adoA3JJ2OsLHYvRCqrQiUN4RbA631P3JJNn9Tw2GoE7BUX1BKlU"
	"cG31AYohnZqCcx0vd+Ogy2ApX2xnU4JeIjFt7vBTQs1VRGpIjZdzSVGcxdfZXILj2ThN"
	"ezzedH8bi0hGbKzsAOYlkuknCwJoqjxw8/QTCzNtM4vxxBl9qSs6iO2tLwuk5zG4TbrB"
	"FlLjUWZofZbW8re72aphL3W8Wcobk/5V2mt7B5QAb6aLyMbzvne8pPaLLvtO3j4eaTpY"
	"27/zGekeKyMxtTt8FiwoefAIh5HseCrNco2e05+Du1os0q5EjpgyMD7t8Cesn5cBRUXc"
	"cqdj69+P3oUy19GWZ1oOYYfQlbDMnfvbxsRW993mpytaVkpR4ODiHH0Qtik2okNRb7Eo"
	"R2dYQLRCnTqmTlGLlHQHUuVmiMxjenyZ7+f2DW0Dm1EEGzzI8QECi/bovBX8RWsMrR12"
	"Tnc1HkxfhYgGkanyJzgCbEVm/8TIkvjsHMHQfLsUCm1NXrwP3yZFhSWhXrCdnRPqA3G9"
	"5rz+F/hfwqL71I3UBupcvPx0asPnKhen+dLdJViPU2ewLlTNuv6gQwgXy5Ts6/5Vnft4"
	"jk+ExD1bpQ/TaqLharu9IXc6Lc0c0WjzOEWQFCdktRQjw77CfZ4XIbi+l6dm3GbXQi9N"
	"SP7RDUcw/lFCdrHiIFhIiE68HYttZVuj5zYg6ek1/kFdgTDkKOTEKHR1N1cc89WYqbIm"
	"wSxirkBHhIxm2qIZIHMa7mrJMkTG2FsNbdYyvwEefl7XaNqesaY6CaBmaBVh6BgtJQqv"
	"jGq6Lgi8vtO6UJduV9tLIqjKiNfYDCmlVZjuQgblbSW13HEkEqu8Bc77LuHt9jwuzGIn"
	"ovTcBgoOzq0YXMvt1V3p3XhfNupzbEpEGPFpHU6cAu2/X9llDqNF8g1MmKgOlpWO7FmJ"
	"Shm0xRRuVAXFv5D9Cr9YJjf54ESLVV+LpMZycP5ZRDmwAdwKuYI2oRfZCztg8ZOnSpCx"
	"XyVWqzNEEwoQPwAyFIt3hXQ5hrjTiSTNQvom45WCH3llzCJahmEVXLiKlwO3K6zDy3sq"
	"lGjVT0V2B9bU5eQC/I6i+mYzG43IiKXZG8977+uXkbOv/LRbdIQwvCioIi9qmCLsoggB"
	"SfAry4oL+SOqOpgjHqvnRGZey6ISZO+wUoki+QdrHh19mHV+rlUEQNKSN5KosLVgzpN7"
	"D8lUw0IGJBZ4RHPVZhEc9HEd4Kwne/rqP8w8j46MmVv7mP4IdU7KoBbkwGMKh3wZ/0Mq"
	"wERfRynAaSG9HQJQVPc7oGQofT6Fyph8DIbgyYpxXH310/WmdEJQtdsc/Q5IDt9SA9Su"
	"CYzbWp++05SHm7zu9MLQm6DvVzhn6Kswkd41leM2php6hmyUgIITCyO9NWTgpXNQ/AIO"
	"84n0jydLQOb/pWAP1cHAOC3KT7uK79WrCNrBHhIrDK55wzXArifLfrEoq5ueAvNrr8JV"
	"o3FWqfmVRy/sXxWW9Ly3DTBbZcrhloif2g2PXU0f2A73sZ8j0gxwCJVufwQA6c+OOUwv"
	"mTM7j9FK2YPMmD7deL9mQGFzc8ICP2zrhSKyi3mMN3Do/kWYgCy3veCCYlElGuTLox0o"
	"xQq/njnPh+jHa7sSzRYeiNsX5KtfeecTSsUfri/f9yAbV7nZY4Q1cU2BpotGWoSltpUM"
	"DCm+Kpq5IYfx70hJpOStgeLV6OhxcOR2wjQBp4Yvcl1rVBICYCh7LT0foSg/JHtHQIsY"
	"vT19ZRJ9Xt6nqlqX4R+orh7SOlQsMdlL77QbCttXqPfcP7GK+14/npfTfBVmgm8Tladr"
	"Is12DWQC8lqSWV+WWyEO9TH/EZWeOuBNbJ4mo9YA7q9fkq+xWJqe5R8fQaqVX4AHLQSP"
	"LdLGIY3CQe5IMIrsZD7wYEtlwSp3qO+rPVwBogvz+wSabkL3Hn/bBpjoahUL1WdeQ/AY"
	"XFmkHqT3RdjSDu/KmCSSHiqL/l+MvnplHMJfzNIjRihfWZDE5WkOIGe9X03KIOu87nD3"
	"+J1mtq2OZ4IJAp6DA9BcmX55iG1FysqEtC8qESUlzfl7G/xGP8WHzZ3m9b0YgJKRICKc"
	"ZlximJmApUPIwaMkgBl5Pyiay+jc0KHk8mLdQwbbSk+XrAHPA5YP9IoyKUk3+nNoVAh3"
	"NAICpOu3KjA73DeppIxAKjbkjNNxQWKPrDI3bigZi1ZVCxjQ7gbOhxiQHUswaT1z0Pt6"
	"ViGiXUH7qf4Q9L6n9OS2w5BLZnlhiu8bjXsiUIca9r49ZZ2N8xS3epv9JZKSBeas3p+6"
	"2O+lQUy8ZSCDC1fxzO1T4FmUoYetpKu0ZLsHndm3xXR56r2MARjUQ22tYhERK/2vK2Cf"
	"w9y0nBf/0PLVQhxoM5kzrryMhmYSDuJE1O3b9MggYPHEdaxiSu5vG5Hn5GtTgbnbZNld"
	"eiyds08BcSHajPsSOHvXhQ41nk312NcXe5IptLq77IWnfa/SPyJ0BBAERD8nytcvM9ye"
	"MFqUqrSR5c5XUy7wexTzAAAAYQTyz5T7hs8yazK6CAlrIOScQiTlQHpqPu3DJsShyvgK"
	"gwsYOqhvpvoKQ1EhCkcOoBOVDYkGHvayNeITIKwmbdNIpBMfgMzlAvdWw/6kC3tNoRhU"
	"T6mFCXk/0/FOQK3Gqes=";

static const char B64_RFC87_SSH_SK[] =
	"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";

static const char B64_RFC87_SSH_SIG[] =
	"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"
	"90rbxElYZ2pRiaFPjg==";
#endif

static const char B64_DRAFT01_44_PK[] =
	"AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAELZoK0dbV59ce8u0Ibe1i5xdzUh9fbbY"
	"TtHwB//jdfokWmyJPiVheB1sbFcffmkFLrwTRmoChOiCvjJxMgzclkh1Vy0zQ2COqc4Y"
	"QdMPu1O4SJIBPf7QzkZshukkl9tsE1qJyxybJznA29RJxgzCAzPn/qIUzZc/mj1EJuBc"
	"FpSKOjP0xfEDRjqPDiUuTR+e/ckW2IBsVzAPAhSYd7dcYmmZXWWfKJclg16SJdz6qz2J"
	"a9pSfI+REGvnOCfAt9RT7oZ+qeV4Mn1XFg6vIrJzGfObVH17g89d6w/A4X56At85TEt5"
	"jKDu3STil6y9Y3fsc/4ga6eJGtfIYzjnvYLvSGScIByVYUN3sttF8DoSBctVEUiREJ9h"
	"q/uh9qe26h9uK/1R4CoMS/1C/CG6Vr6QoRSzjcLoyUpkGnOwSsgBccX8dmh0p0DSDoYd"
	"RtoF3nOaHsEZaNvL8eLR4IlN+R/Ml9vM9u1En/J2TBYO9W9Qo+0zaLOhlm/JqGDL96fi"
	"A4LHG/ftd0Ons/1D/MezcLFhVTdQXl1X+LSmSfux8A9IBDwq9Kvw3lrtvaKCC85lPAYL"
	"SbbdB5ulPm73sRAp8lxl1hlYrojrJXmuORmZzuHqMmCwxWp1eaRdg+PScVh4POsOYK3W"
	"nwaDjKywpgdxEW+BoUm0WTtJRry7H4b0i9sCQQAW+cUcFlqJuyyOC/VcwcLa+Xa/A52B"
	"oUQ78HrmM4o/ElLPM1Z5Mt9Ug4c7z0sQ9S7ebPT9jmxlEUqvFNvV2B4NqDloE3pjfeTV"
	"7WDx5PB+Z4UGzXVC4kg9dztxL84ssqsteoIP3MeI2F7ESZAZI66tTHetwCpHXkc3qa/n"
	"ZADcrA2b7R+mnhOqJDkSpbVu6Nzs0zyyb8KgC+TS7b4djSmG4NDZA0Wkgl82HgARXSw4"
	"UGERojTSW1OKxA+0U2PN9b0xKXts3HpJK7qTvUY8YNnbf6LIJCb0ykZCw1QHOVXwHx78"
	"0DJYOH3kn9X0DdqdOJwK5n5bsHAHRbHAFQzFuVe1yhubeHSgV6H0Q1Agc40l91mZzLlf"
	"MHEtMCf8mc756YR99cDga7u20njyTBK96JnjdYtStNr8cacN5vMgvFNxwkbuP7QtXj0J"
	"Hpgw72P3zps/PvxG5/e1cs9uY0IY6Tj0GGwR+A7UbWJSBK2LfYOKjD/3B/OBtiTk8ndo"
	"bBowfs6NkFSPe6NFVesSw5jcO8v4HYCox5xe+tWAlJFCL75wJ49m9oSs+8NJfT5YRi9h"
	"4rbvL0QY5xGtdOZDiKINSG0DwJpkzGQuyQclfy/S04SWMATLJS/+7RYiU7D9UVV5vodY"
	"LPfIciFXpq03/vrgFO7laM+IRGvdPCNepCAJtuehUcmhHQVDtNC74PmUFbltDEQV8x4B"
	"4tiIt7BXcc+5lK+DjW89gEu5FWXtei5SFxgJLrW3kBWToMlnuZdAq15IENNp1fxaUN+3"
	"5UJ/ubNaEwLhiMo57UAEwET1KgonL5cF6H2yGm+fz4aT8Vw7wIaQPVQgdtMS6OJGiPiH"
	"GLAhqVEyyZHpa5dPOVYuBP/Pkp+kR5FRpIjmnuW0Xu26vLDuRIzrXug0DHVNvnXTvnxc"
	"Ii1ZIV0hp8OLj2YYn4sgCjSdPp9mdyrmKZ2PQzuz12fKWlaRFteuVk73jk6+qB6rHyny"
	"f1Bn8d82bJymm/AEP4lmYkH3kltsqGmFyGQ0eK6sTV/ZIJmdbBXzHka1mOZ+MZfIJpjW"
	"LDDM0qzTvJYNEm1c4PvgXboV86ihFx79Xfzil9Fa5HvAcUolQD9Hdsf4Aebu";

#if DROPBEAR_MLDSA44_ED25519
static const char B64_DRAFT01_44_SK[] =
	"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"
	"SeD+kTAGZIg8b2g=";
#endif

static const char B64_DRAFT01_87_PK[] =
	"AAAAEHNzaC1tbGRzYTg3LXAzODQAAAqF09SqElixRo7OTMd9QM+zZ+4tIPc//CFzINDo"
	"rWIq6Sm4E790ILO4Aqao4VmTn1/XhKndk9/JCUx3MyFY+t5VV6VM7t36nnpwlADaeN8l"
	"EKfwVHIRWsQrGLrabULfG2tITFz5NhFgKIHygaVb4fNy4gyRwrcv83yr1JdxTevEU9sO"
	"5Kav7kkpL02yAP3Lw9Z5d6vXbRENHBTlBEp7lfZmIgWqrs8X/C4Hzr0XbPmYjBl0O66c"
	"PbzIWPTmY+9HyR8bf3p4THupoqXcFkU/Yc6wRRUDLhfrlehWB1kmzisEJruF+Y8bRgc2"
	"+Q70mluaanfKoTCJegSxq8HEhY6OC/yFtnKhcArk0lLCFa8u6nubn56WwofB8h242DIF"
	"LOSIBMoggtPmx35AY49nSomTvh52bBb5bBVt4Nr4JM0FM9miraPClqF364jSk0ngH19F"
	"nSgTqUESklEBGTmooIhLpK4L3xgXGh1lR1Eg1rZaixqUpHcHwf+ajylaP1NgnKRRzwAe"
	"BMVQXtuL8QYG9I0U0AbLa4jrxx2ylXCMRgSP/2yuXoOeCypl53gxjO+Ci3nZD+OGqNEz"
	"uSviHtel/41OMJXGt5zLHYuMAZA80zk8kqknj5CwMEOkKy2pTGFHf8iLbK/m0FetUkv9"
	"xadPGqVGchVrbO9S8DyfsmSRWWVJcHSF5A0aSYpesQzaL1tXiOA3D/TMWOaz01rwaQ+C"
	"AKWLBjNNcV5ffr5aPylfHZZHb0AthWN3p4oBA6pU3htRmSV+Fxz2HBWASxMWAJVUb1YA"
	"Glutb8aLwT+VxwdyxnE1XQ97nBV98qM9nxpIXs56e6KzsTtuMcGB4DLfOPCylOtwFFO4"
	"1xZApebjb157ajSbCn431IcpP4z4zhscUz963LSM73b5tSdmU8UMsU6P3jGvwY0jN6oP"
	"8jnpJ5waeHll5a6i5BwejjSKwSB6VsDiy3pbxUm0wYV+Ytfq5mfm6LnR8OtBugklKpdl"
	"wm0eFiH7nXnOpI5zk5KAWVB/z5iDvQPjt+6ESlZs0vbXd+uof4kH3Nbajj1nwIcqzLl1"
	"Fj/ElpUyuGUR3AZ/jUERIrlHc6D0nAZTl0wmFfNwWfa8wSady9nhiwJzNinYY6foGJ1x"
	"ek1lNPgpZr3h7Q1OVq5pUfG5y+RpvofC74b9wGjL1v1dtg3U6i24eTniU7g/uxM53RME"
	"E+oeGza3O9fm7yoAvtkHwqYjeyUHh/tiwUWEqgR/CeTu7MWp676ElbZcdhfld/V10RS7"
	"PkgHO6Szg3CCjpkzzBhTkTiMh+1pIZommo17I9IVqglZ4j5SgnYW64uNXOWe08jFpptO"
	"Iw6331dQzMTjpnK2zx3u7/kXV15nFnLJOYarjb9LsrrWDv703vROxO9MvgZXB9J4pz0j"
	"0GWjuFllnII9EKP192zzX/t4LXbV1N44DONBB0UdXakOUsDNhuGuSHrjx+lHgAahLo7G"
	"3dOcIcxVD+GtjZyT0mI1JkFA6G1Ur9Rh0mrQfp503lMSD6uXJHv6Z0UDzGGd3c+cm8Jl"
	"H7UyU14LBsPLofzJ3EytvqD8RwF9hpnEW5Jq5OFrIUPcIKMMCiPqkBzQgsMU08zxSaWf"
	"llRaZf6ij4cq1TS3/tyBIZzEjMWY6NIdASdBrVLdzOEs3UHaA2KdydTGfHgXYGPsWJrj"
	"3IYFJxeK8HbZgC6aKHEfQv6IrLmt3ExuCnMYpWs/bO4z+gvw4WV+rrry4HLkNNo6+04z"
	"LeSE4l5/Q5xBF+8tjcEvvYJ/j38CDPKwphE19ZVSv0Twr3751Ej8Ind03+xwulHvTYQq"
	"8Ft5VGYaXsSMZDXQ/3WyQNXETcryvUApERa5Ek0OXwhvs+5QX/PNAza7PBn69n+ICXh6"
	"5MTx+ghG7wjSDeZym4AZwIffYU2j/TMTEjPnDg0nMz9AUzCcwjPLj3v+NsQ7KKJZEW+x"
	"VbWsRN0zwldtxzNhI3vLF6z/NMaz3+BhQrOzeGOvp7uBL0NHhdIxicQAexPbi+jxElf4"
	"bi8RI+/ZAwhvdgCStYoMe+/DK4jGtFgQJ8NH00Gtgt1AgFgUQ+ZfBuNFSpfG0qOf11fv"
	"8IMXEkzpnUc6MFxm3hJLqbkXgGeGpl+qqlu+atM+VXJVcoDhNkWznKiR2RCLO0b/JoU4"
	"uDI1MFd5/zgInQrAPReyqIV7VSwWvY5/D4ny2V875iIcBFWcBtdbMZxeR4x7J7Oi2HIm"
	"7KqS2qog/kJGNTWv4phNApe00/PaPKp+HRx+HTp+n9/fCXnb6YLAwWVlc+2tNDP9/bJz"
	"y62IDwMQ1/LrKqxipzxHR1Hm7clmJcnsteTr5pifLVU77NWCUYxREuWJ9i9dOcWw9L3c"
	"edF5MSObe20SkTR5IkB3qj1+OnzxQ6bROhUYHXBsaahZTE25erWNW7WByF/3ojvUBID/"
	"7ucRSOzdRQ13qKPbsjLVi0ZIJDCKax7AwcsgiTIhPCeNjkpgbmsDBoKYc4CbiaXdObyr"
	"EAMdXGHvzCKFWMW/AUDHoA1u1hKlTypqOqs/sWOjNWgCWAyS/35Bcu0E1AJANAceign0"
	"BKHDWeA0I47bX+t/P35T3cUaNKr2NjisRmhAn+LAlpvZ18jugMwcnR8fcpwILUBWXICv"
	"HNbSYl84477YAOtVSsY7ALYiMRqV0o2vg+oj9rzYnGftY3QOm09ZNjOIM+7G0bj3aHIx"
	"jb0xmKGG5Pd0tnWUIDLjSSidDx1iac4VweHfgYJCWyDJ4XB0W58pQmENP+tBm9JSJ/jx"
	"TLq5AVF3VcrSQavgrxr/ikQCyl/czw/FF0g+Cy9339mbUA7ZfRJ1pCXEZTKIqRSS8Ay6"
	"heuHao5KynqHAeI6L6AbgbHliSt36jXGtCTg6q16rxC6JTIo1jLLR3HX4eSiml4PDWbe"
	"GoooNHPGs4efAkHo433l32D0t6IArrubDyCYgWOVrihfa6n2CoeG3TTgOlzPWIZK4Mmh"
	"9zFcEMaIc1v9Ggc5+9ylkBc1Wle8MRlq+l3c0zQB/5eFshQqVYXf0EWDWsyHmlZ4tBKf"
	"vQR7gePPimW4U0QXHNqRqHaydf8O1CeIRo/rCEvKNp1WFRyooUNp0b37wiUBDcSPZAiJ"
	"9fkeERiEIsP7dtDTa3pHiwcFqwNgwkLRt8YZpZ2wFwLhjXeg3blJ3bUQqPhEG6G8wENY"
	"p5TKyn4ZK9P26m3kUQ5S2A5qG7QRiOspRq0JLTDVR2z8Kyx2ErEunKcfCZZederL8t6k"
	"9uCdm7zOZY8iAwamxXLA0jW5GVPh05FMY2Pgd5CMDx9X/X0e1Zt2H1SA30ND9Jy3alMP"
	"5rvnQBhhJus6epE7FLcuxQDJLOqbcNsljqA6fAu7TwSj9CKVdDs0fo8xUHF4IU/uOXng"
	"FTKVPC1bTQrm6saXKFvkfvZhl2zaa7r5d/uqo9FhsWqiNsZew/sZfC/gfhF5LwSl/3Sr"
	"K6zPrypcCRZexjcjBaKbAAAAYQQUDoskCgRIhq5OlwTaxr6MjaYFzpYmORhmjlpjoRLg"
	"mxKG+C4meQGJlsanu89OMbhrSAjop+laeUrGLXWOPyvvNtV23qUClozVJ2qkjkpE6Q/v"
	"ez8XKvAwuPOZoEWyLWk=";

#if DROPBEAR_MLDSA87_P384
static const char B64_DRAFT01_87_SK[] =
	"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"
	"0g==";
#endif

static buffer *decode_b64_buf(const char *b64) {
	unsigned long outlen = (unsigned long)strlen(b64);
	buffer *buf = buf_new((unsigned int)outlen + 16U);
	int rc;

	rc = base64_decode((const unsigned char *)b64,
		(unsigned long)strlen(b64), buf->data, &outlen);
	ASSERT_EQ(rc, CRYPT_OK);
	buf_setlen(buf, (unsigned int)outlen);
	buf_setpos(buf, 0);
	return buf;
}

#if DROPBEAR_COMPSIG_DEP
static buffer *wrap_outer_buf(const buffer *inner) {
	buffer *out = buf_new(inner->len + 16U);
	buf_putbufstring(out, inner);
	buf_setpos(out, 0);
	return out;
}

static void make_tmp_path(char *out, size_t out_sz, const char *tag) {
	const char *td = getenv("TMPDIR");
	int n;
	if (td == NULL || td[0] == '\0') {
		td = ".";
	}
	n = snprintf(out, out_sz, "%s/db_unit_%ld_%s",
		td, (long)getpid(), tag);
	ASSERT_TRUE(n > 0 && (size_t)n < out_sz);
}

static void expect_buf_eq(const buffer *a, const buffer *b) {
	ASSERT_EQ(a->len, b->len);
	ASSERT_EQ(memcmp(a->data, b->data, a->len), 0);
}
#endif

#if DROPBEAR_MLDSA44_ED25519
static buffer *read_ossh_pem_raw(const char *path) {
	FILE *fp = fopen(path, "r");
	char line[256];
	buffer *b64 = buf_new(8192);
	buffer *raw = NULL;
	unsigned long outlen;
	int rc;

	ASSERT_TRUE(fp != NULL);
	while (fgets(line, sizeof(line), fp) != NULL) {
		size_t llen;
		if (strncmp(line, "-----", 5) == 0) {
			continue;
		}
		llen = strlen(line);
		while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r')) {
			llen--;
		}
		buf_putbytes(b64, (const unsigned char *)line, (unsigned int)llen);
	}
	fclose(fp);
	raw = buf_new(b64->len + 16U);
	outlen = raw->size;
	rc = base64_decode(b64->data, b64->len, raw->data, &outlen);
	ASSERT_EQ(rc, CRYPT_OK);
	buf_setlen(raw, (unsigned int)outlen);
	buf_setpos(raw, 0);
	buf_burn_free(b64);
	return raw;
}

static void write_ossh_pem_raw(const char *path, const unsigned char *raw, unsigned int raw_len) {
	FILE *fp = fopen(path, "w");
	unsigned long b64max = (unsigned long)BASE64_ENC_LEN(raw_len) + 16UL;
	unsigned char *b64 = m_malloc(b64max);
	unsigned long b64len = b64max;
	int rc;
	unsigned long off;

	ASSERT_TRUE(fp != NULL);
	rc = base64_encode(raw, raw_len, b64, &b64len);
	ASSERT_EQ(rc, CRYPT_OK);
	fputs("-----BEGIN OPENSSH PRIVATE KEY-----\n", fp);
	for (off = 0; off < b64len; off += 64) {
		unsigned long chunk = b64len - off;
		if (chunk > 64) {
			chunk = 64;
		}
		fwrite(b64 + off, 1, chunk, fp);
		fputc('\n', fp);
	}
	fputs("-----END OPENSSH PRIVATE KEY-----\n", fp);
	fclose(fp);
	m_burn(b64, (unsigned int)b64max);
	m_free(b64);
}
#endif

#if DROPBEAR_MLDSA44_ED25519
static void build_mldsa44_pub_wire(buffer *dst, const char *alg, unsigned int alglen,
	unsigned int rawlen, const unsigned char *mldsa_pk,
	const unsigned char *ed_pk) {
	buf_setlen(dst, 0);
	buf_setpos(dst, 0);
	buf_putstring(dst, alg, alglen);
	buf_putint(dst, rawlen);
	buf_putbytes(dst, mldsa_pk, MLDSA44_PK_LEN);
	buf_putbytes(dst, ed_pk, ED25519_KEY_LEN);
	buf_setpos(dst, 0);
}
#endif

static void test_bounds_and_algolist(void) {
#if DROPBEAR_USER_ALGO_LIST
	algo_type empty_algos[1];
	algo_type skipped_algos[4];
	algo_type big_algos[26];
	char big_names[25][32];
	char *s = NULL;
	char expected[1024];
	unsigned int i;
#endif

	tests_run++;

	ASSERT_TRUE(MAX_PUBKEY_SIZE > 0U);
	ASSERT_TRUE(MAX_PRIVKEY_SIZE > 0U);
	ASSERT_TRUE(MAX_SIG_SIZE > 0U);
#if DROPBEAR_MLDSA44_ED25519
	ASSERT_TRUE(MAX_PUBKEY_SIZE >= (4U + 19U + 4U + 1312U + 32U));
	ASSERT_TRUE(MAX_PRIVKEY_SIZE >= (4U + 19U + 4U + 1312U + 32U) + (4U + 64U));
	ASSERT_TRUE(MAX_SIG_SIZE >= (4U + 19U + 4U + 2420U + 64U));
#endif
#if DROPBEAR_MLDSA87_P384
	ASSERT_TRUE(MAX_PUBKEY_SIZE >= (4U + 16U + 4U + 2592U + 4U + 97U));
	ASSERT_TRUE(MAX_PRIVKEY_SIZE >= (4U + 16U + 4U + 2592U + 4U + 97U) + (4U + 32U + 4U + 49U));
	ASSERT_TRUE(MAX_SIG_SIZE >= (4U + 16U + 4U + 4627U + 2U * (4U + 49U)));
#endif
	ASSERT_TRUE(MAX_STRING_LEN >= MAX(MAX_PUBKEY_SIZE, MAX_SIG_SIZE));
#if DROPBEAR_CLI_AGENTFWD
	ASSERT_TRUE(MAX_AGENT_REPLY == MAX(MAX_AGENT_IDENTITIES_LEN, MAX_AGENT_SIGN_RESP_LEN));
	ASSERT_TRUE(MAX_AGENT_REPLY >= (1U + SSH_STRING_LEN(MAX_SIG_SIZE)));
#endif
	ASSERT_EQ(DROPBEAR_MAX_LINE_LENGTH, MAX(MAX_AUTHKEYS_LINE + MAX_CMD_LEN, MAX_KNOWNHOSTS_LINE));
	ASSERT_TRUE(DROPBEAR_MAX_LINE_LENGTH >= (BASE64_ENC_LEN(MAX_PUBKEY_SIZE) + 128U));

#if DROPBEAR_USER_ALGO_LIST
	empty_algos[0].name = NULL;
	empty_algos[0].val = 0;
	empty_algos[0].data = NULL;
	empty_algos[0].usable = 0;
	empty_algos[0].mode = NULL;
	s = algolist_string(empty_algos);
	ASSERT_EQ(strcmp(s, ""), 0);
	m_free(s);

	memset(skipped_algos, 0, sizeof(skipped_algos));
	skipped_algos[0].name = "skip-me";
	skipped_algos[0].usable = 0;
	skipped_algos[1].name = "keep-me";
	skipped_algos[1].usable = 1;
	skipped_algos[2].name = "skip-me-too";
	skipped_algos[2].usable = 0;
	s = algolist_string(skipped_algos);
	ASSERT_EQ(strcmp(s, "keep-me"), 0);
	m_free(s);

	s = algolist_string(sigalgs);
#if DROPBEAR_MLDSA44_ED25519
	ASSERT_TRUE(strstr(s, "ssh-mldsa44-ed25519") != NULL);
#else
	ASSERT_TRUE(strstr(s, "ssh-mldsa44-ed25519") == NULL);
#endif
#if DROPBEAR_MLDSA87_P384
	ASSERT_TRUE(strstr(s, "ssh-mldsa87-p384") != NULL);
#else
	ASSERT_TRUE(strstr(s, "ssh-mldsa87-p384") == NULL);
#endif
	m_free(s);

	s = algolist_string(sshkex);
	ASSERT_TRUE(strlen(s) > 0);
	m_free(s);

	memset(big_algos, 0, sizeof(big_algos));
	expected[0] = '\0';
	for (i = 0; i < 25; i++) {
		snprintf(big_names[i], sizeof(big_names[i]),
			"custom-algo-name-entry-%02u", i);
		big_algos[i].name = big_names[i];
		big_algos[i].usable = 1;
		if (i > 0) {
			strcat(expected, ",");
		}
		strcat(expected, big_names[i]);
	}
	ASSERT_TRUE(strlen(expected) > 500U);
	s = algolist_string(big_algos);
	ASSERT_EQ(strcmp(s, expected), 0);
	m_free(s);
#endif
}

static void test_libcrux_glue(void) {
	unsigned char seed1[MLDSA_SEED_LEN];
	unsigned char seed2[MLDSA_SEED_LEN];
	unsigned char ctx[256];
	unsigned char msg[17];

	tests_run++;

	memset(seed1, 0x11, sizeof(seed1));
	memset(seed2, 0x22, sizeof(seed2));
	memset(ctx, 0x42, sizeof(ctx));
	memcpy(msg, "libcrux-unit-test", sizeof(msg));

#if DROPBEAR_MLKEM768
	{
		unsigned char pk[crypto_kem_mlkem768_PUBLICKEYBYTES];
		unsigned char sk[crypto_kem_mlkem768_SECRETKEYBYTES];
		unsigned char ct[crypto_kem_mlkem768_CIPHERTEXTBYTES];
		unsigned char ss_enc[crypto_kem_mlkem768_BYTES];
		unsigned char ss_dec[crypto_kem_mlkem768_BYTES];

		ASSERT_EQ(crypto_kem_mlkem768_keypair(pk, sk), 0);
		ASSERT_EQ(crypto_kem_mlkem768_enc(ct, ss_enc, pk), 0);
		ASSERT_EQ(crypto_kem_mlkem768_dec(ss_dec, ct, sk), 0);
		ASSERT_EQ(memcmp(ss_enc, ss_dec, crypto_kem_mlkem768_BYTES), 0);

		ct[0] ^= 0x01;
		ASSERT_EQ(crypto_kem_mlkem768_dec(ss_dec, ct, sk), 0);
		ASSERT_TRUE(memcmp(ss_enc, ss_dec, crypto_kem_mlkem768_BYTES) != 0);
		ct[0] ^= 0x01;

		ct[crypto_kem_mlkem768_CIPHERTEXTBYTES - 1] ^= 0x80;
		ASSERT_EQ(crypto_kem_mlkem768_dec(ss_dec, ct, sk), 0);
		ASSERT_TRUE(memcmp(ss_enc, ss_dec, crypto_kem_mlkem768_BYTES) != 0);

		pk[crypto_kem_mlkem768_PUBLICKEYBYTES - 1] ^= 0x01;
		ASSERT_EQ(crypto_kem_mlkem768_enc(ct, ss_enc, pk), 0);
		ASSERT_EQ(crypto_kem_mlkem768_dec(ss_dec, ct, sk), 0);
		ASSERT_TRUE(memcmp(ss_enc, ss_dec, crypto_kem_mlkem768_BYTES) != 0);

		/* Non-canonical coefficient (0xFFF >= q=3329) must fail FIPS 203 validation */
		pk[0] = 0xFF;
		pk[1] = 0xFF;
		ASSERT_EQ(crypto_kem_mlkem768_enc(ct, ss_enc, pk), -1);
	}
#endif

#if DROPBEAR_MLDSA44_DEP
	{
		unsigned char pk1[MLDSA44_PK_LEN], pk2[MLDSA44_PK_LEN], pk3[MLDSA44_PK_LEN];
		unsigned char sk1[MLDSA44_SK_LEN], sk2[MLDSA44_SK_LEN], sk3[MLDSA44_SK_LEN];
		unsigned char sig[MLDSA44_SIG_LEN];

		memset(pk1, 0xAA, sizeof(pk1));
		memset(sk1, 0xAA, sizeof(sk1));
		memset(pk2, 0x55, sizeof(pk2));
		memset(sk2, 0x55, sizeof(sk2));
		memset(sig, 0xAA, sizeof(sig));

		dropbear_mldsa44_keypair_from_seed(seed1, pk1, sk1);
		dropbear_mldsa44_keypair_from_seed(seed1, pk2, sk2);
		dropbear_mldsa44_keypair_from_seed(seed2, pk3, sk3);
		ASSERT_EQ(memcmp(pk1, pk2, MLDSA44_PK_LEN), 0);
		ASSERT_EQ(memcmp(sk1, sk2, MLDSA44_SK_LEN), 0);
		ASSERT_TRUE(memcmp(pk1, pk3, MLDSA44_PK_LEN) != 0);

		/* ctx=NULL, ctx_len=0 */
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, msg, sizeof(msg), NULL, 0, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), NULL, 0, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 1, sig), DROPBEAR_FAILURE);

		/* msg=NULL, msg_len=0 */
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, NULL, 0, ctx, 5, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, NULL, 0, ctx, 5, sig), DROPBEAR_SUCCESS);

		/* Boundary ctx_len == 255 vs 256 */
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, msg, sizeof(msg), ctx, 256, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 256, sig), DROPBEAR_FAILURE);

		/* NULL pointer guards when length > 0 */
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, NULL, 1, ctx, 0, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa44_sign(sk1, msg, 1, NULL, 1, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, NULL, 1, ctx, 0, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, 1, NULL, 1, sig), DROPBEAR_FAILURE);

		/* Corrupted ctx / msg / sig / pk */
		ctx[254] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		ctx[254] ^= 0x01;

		msg[0] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		msg[0] ^= 0x01;

		sig[0] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		sig[0] ^= 0x01;
		sig[MLDSA44_SIG_LEN - 1] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		sig[MLDSA44_SIG_LEN - 1] ^= 0x01;

		pk1[0] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		pk1[0] ^= 0x01;
		pk1[MLDSA44_PK_LEN - 1] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa44_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
	}
#endif

#if DROPBEAR_MLDSA87_DEP
	{
		unsigned char pk1[MLDSA87_PK_LEN], pk2[MLDSA87_PK_LEN], pk3[MLDSA87_PK_LEN];
		unsigned char sk1[MLDSA87_SK_LEN], sk2[MLDSA87_SK_LEN], sk3[MLDSA87_SK_LEN];
		unsigned char sig[MLDSA87_SIG_LEN];

		memset(pk1, 0xAA, sizeof(pk1));
		memset(sk1, 0xAA, sizeof(sk1));
		memset(pk2, 0x55, sizeof(pk2));
		memset(sk2, 0x55, sizeof(sk2));
		memset(sig, 0xAA, sizeof(sig));

		dropbear_mldsa87_keypair_from_seed(seed1, pk1, sk1);
		dropbear_mldsa87_keypair_from_seed(seed1, pk2, sk2);
		dropbear_mldsa87_keypair_from_seed(seed2, pk3, sk3);
		ASSERT_EQ(memcmp(pk1, pk2, MLDSA87_PK_LEN), 0);
		ASSERT_EQ(memcmp(sk1, sk2, MLDSA87_SK_LEN), 0);
		ASSERT_TRUE(memcmp(pk1, pk3, MLDSA87_PK_LEN) != 0);

		ASSERT_EQ(dropbear_mldsa87_sign(sk1, NULL, 0, NULL, 0, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, NULL, 0, NULL, 0, sig), DROPBEAR_SUCCESS);

		ASSERT_EQ(dropbear_mldsa87_sign(sk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_SUCCESS);
		ASSERT_EQ(dropbear_mldsa87_sign(sk1, msg, sizeof(msg), ctx, 256, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, msg, sizeof(msg), ctx, 256, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa87_sign(sk1, NULL, 1, ctx, 0, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa87_sign(sk1, msg, 1, NULL, 1, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, NULL, 1, ctx, 0, sig), DROPBEAR_FAILURE);
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, msg, 1, NULL, 1, sig), DROPBEAR_FAILURE);

		sig[MLDSA87_SIG_LEN - 1] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
		sig[MLDSA87_SIG_LEN - 1] ^= 0x01;
		pk1[MLDSA87_PK_LEN - 1] ^= 0x01;
		ASSERT_EQ(dropbear_mldsa87_verify(pk1, msg, sizeof(msg), ctx, 255, sig), DROPBEAR_FAILURE);
	}
#endif
}

#if DROPBEAR_COMPSIG_DEP
static void test_composite_m_prime(void) {
	static const unsigned char sha512_empty[64] = {
		0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd,
		0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d, 0x80, 0x07,
		0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc,
		0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce,
		0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0,
		0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
		0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81,
		0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e
	};
	static const unsigned char sha512_fox[64] = {
		0x91, 0xea, 0x12, 0x45, 0xf2, 0x0d, 0x46, 0xae,
		0x9a, 0x03, 0x7a, 0x98, 0x9f, 0x54, 0xf1, 0xf7,
		0x90, 0xf0, 0xa4, 0x76, 0x07, 0xee, 0xb8, 0xa1,
		0x4d, 0x12, 0x89, 0x0c, 0xea, 0x77, 0xa1, 0xbb,
		0xc6, 0xc7, 0xed, 0x9c, 0xf2, 0x05, 0xe6, 0x7b,
		0x7f, 0x2b, 0x8f, 0xd4, 0xc7, 0xdf, 0xd3, 0xa7,
		0xa8, 0x61, 0x7e, 0x45, 0xf3, 0xc4, 0x63, 0xd4,
		0x81, 0xc7, 0xe5, 0x86, 0xc3, 0x9a, 0xc1, 0xed
	};
	const char *fox = "The quick brown fox jumps over the lazy dog.";
	char long_label[257];
	unsigned char out[COMPSIG_M_PRIME_LEN(256U)];
	unsigned int out_len = 0;
	unsigned int expected_len;
	buffer *sbuf = NULL;

	tests_run++;
	memset(long_label, 'A', sizeof(long_label) - 1);
	long_label[sizeof(long_label) - 1] = '\0';

	ASSERT_EQ(compsig_build_m_prime(NULL, 5, (const unsigned char *)"a", 1,
		out, (unsigned int)sizeof(out), &out_len), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime("test-label", 0U,
		(const unsigned char *)"a", 1,
		out, (unsigned int)sizeof(out), &out_len), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime("test-label", 10U,
		(const unsigned char *)"a", 1,
		NULL, (unsigned int)sizeof(out), &out_len), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime("test-label", 10U,
		(const unsigned char *)"a", 1,
		out, (unsigned int)sizeof(out), NULL), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime("test-label", 10U,
		NULL, 1, out, (unsigned int)sizeof(out), &out_len), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime(long_label, 255U,
		(const unsigned char *)"a", 1,
		out, COMPSIG_M_PRIME_LEN(255U), &out_len), DROPBEAR_SUCCESS);
	ASSERT_EQ(out_len, COMPSIG_M_PRIME_LEN(255U));
	ASSERT_EQ(compsig_build_m_prime(long_label, 256U,
		(const unsigned char *)"a", 1,
		out, (unsigned int)sizeof(out), &out_len), DROPBEAR_FAILURE);

	sbuf = buf_new(16);
	ASSERT_EQ(compsig_buf_expect_str(NULL, "abc", 3U), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, NULL, 3U), DROPBEAR_FAILURE);
	/* Empty buffer (pos == len) */
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "abc", 3U), DROPBEAR_FAILURE);
	/* Truncated < 4-byte length prefix */
	buf_putbytes(sbuf, (const unsigned char *)"\0\0\0", 3);
	buf_setpos(sbuf, 0);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "abc", 3U), DROPBEAR_FAILURE);
	/* Exact match of 0-length string at exact buffer end */
	buf_setlen(sbuf, 0);
	buf_putstring(sbuf, "", 0);
	buf_setpos(sbuf, 0);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "", 0U), DROPBEAR_SUCCESS);
	/* Exact match of 3-byte string at exact buffer end */
	buf_setlen(sbuf, 0);
	buf_putstring(sbuf, "abc", 3);
	buf_setpos(sbuf, 0);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "abc", 3U), DROPBEAR_SUCCESS);
	/* Mismatched string content and truncated payload */
	buf_setpos(sbuf, 0);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "abd", 3U), DROPBEAR_FAILURE);
	buf_setlen(sbuf, 0);
	buf_putint(sbuf, 3);
	buf_putbytes(sbuf, (const unsigned char *)"ab", 2);
	buf_setpos(sbuf, 0);
	ASSERT_EQ(compsig_buf_expect_str(sbuf, "abc", 3U), DROPBEAR_FAILURE);
	buf_free(sbuf);

	expected_len = COMPSIG_M_PRIME_LEN(10U);
	ASSERT_EQ(compsig_build_m_prime("test-label", 10U,
		(const unsigned char *)"a", 1,
		out, expected_len - 1U, &out_len), DROPBEAR_FAILURE);
	ASSERT_EQ(compsig_build_m_prime("test-label", 10U,
		(const unsigned char *)"a", 1,
		out, expected_len, &out_len), DROPBEAR_SUCCESS);
	ASSERT_EQ(out_len, expected_len);

#if DROPBEAR_MLDSA87_P384
	ASSERT_EQ(compsig_build_m_prime(COMPSIG_LABEL_87_P384, COMPSIG_LABEL_87_P384_LEN,
		NULL, 0, out, (unsigned int)sizeof(out), &out_len), DROPBEAR_SUCCESS);
	ASSERT_EQ(out_len, 32U + COMPSIG_LABEL_87_P384_LEN + 1U + 64U);
	ASSERT_EQ(memcmp(out, "CompositeAlgorithmSignatures2025", 32), 0);
	ASSERT_EQ(memcmp(out + 32, COMPSIG_LABEL_87_P384, COMPSIG_LABEL_87_P384_LEN), 0);
	ASSERT_EQ(out[32 + COMPSIG_LABEL_87_P384_LEN], 0x00);
	ASSERT_EQ(memcmp(out + 32 + COMPSIG_LABEL_87_P384_LEN + 1, sha512_empty, 64), 0);
#else
	(void)sha512_empty;
#endif

#if DROPBEAR_MLDSA44_ED25519
	ASSERT_EQ(compsig_build_m_prime(COMPSIG_LABEL_44_ED25519, COMPSIG_LABEL_44_ED25519_LEN,
		(const unsigned char *)fox, (unsigned int)strlen(fox),
		out, (unsigned int)sizeof(out), &out_len), DROPBEAR_SUCCESS);
	ASSERT_EQ(out_len, 32U + COMPSIG_LABEL_44_ED25519_LEN + 1U + 64U);
	ASSERT_EQ(memcmp(out, "CompositeAlgorithmSignatures2025", 32), 0);
	ASSERT_EQ(memcmp(out + 32, COMPSIG_LABEL_44_ED25519, COMPSIG_LABEL_44_ED25519_LEN), 0);
	ASSERT_EQ(out[32 + COMPSIG_LABEL_44_ED25519_LEN], 0x00);
	ASSERT_EQ(memcmp(out + 32 + COMPSIG_LABEL_44_ED25519_LEN + 1, sha512_fox, 64), 0);
#else
	(void)fox;
	(void)sha512_fox;
#endif
}
#endif /* DROPBEAR_COMPSIG_DEP */

static void test_crypto_helpers(void) {
	/* RFC 8032 Section 7.1 TEST 1 */
	static const unsigned char rfc8032_sk1[32] = {
		0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
		0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
		0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
		0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
	};
	static const unsigned char rfc8032_pk1[32] = {
		0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
		0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
		0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
		0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
	};
	unsigned char pk[32];
#if DROPBEAR_ED25519_DEP
	dropbear_ed25519_key rand_key;
#endif

	tests_run++;

#if DROPBEAR_ED25519_DEP
	memset(pk, 0xAA, sizeof(pk));
	dropbear_ed25519_pub_from_seed(rfc8032_sk1, pk);
	ASSERT_EQ(memcmp(pk, rfc8032_pk1, 32), 0);

	dropbear_ed25519_make_key(&rand_key);
	dropbear_ed25519_pub_from_seed(rand_key.priv, pk);
	ASSERT_EQ(memcmp(pk, rand_key.pub, 32), 0);
#else
	(void)rfc8032_sk1;
	(void)rfc8032_pk1;
	(void)pk;
#endif

#if DROPBEAR_ECC && DROPBEAR_ECC_384 && DROPBEAR_ECDSA_DEP
	{
		ecc_key *eck = gen_ecdsa_priv_key(384);
		ecc_key blank;
		void *order = NULL, *prime = NULL, *saved_k = NULL, *mp_one = NULL;
		buffer *sigbuf = buf_new(256);
		buffer *badbuf = buf_new(256);
		unsigned char msg[5] = { 1, 2, 3, 4, 5 };

		ASSERT_EQ(dropbear_ecc_validate_priv_key(NULL), DROPBEAR_FAILURE);
		memset(&blank, 0, sizeof(blank));
		ASSERT_EQ(dropbear_ecc_validate_priv_key(&blank), DROPBEAR_FAILURE);
		blank.dp = eck->dp;
		ASSERT_EQ(dropbear_ecc_validate_priv_key(&blank), DROPBEAR_FAILURE);

		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_SUCCESS);

		ASSERT_EQ(ltc_init_multi(&saved_k, &order, &prime, &mp_one, NULL), CRYPT_OK);
		ASSERT_EQ(ltc_mp.set_int(mp_one, 1), CRYPT_OK);

		/* Mutate Q.x, Q.y, Q.z individually */
		ASSERT_EQ(ltc_mp.add(eck->pubkey.x, mp_one, eck->pubkey.x), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(eck->pubkey.x, mp_one, eck->pubkey.x), CRYPT_OK);

		ASSERT_EQ(ltc_mp.add(eck->pubkey.y, mp_one, eck->pubkey.y), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(eck->pubkey.y, mp_one, eck->pubkey.y), CRYPT_OK);

		ASSERT_EQ(ltc_mp.add(eck->pubkey.z, mp_one, eck->pubkey.z), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(eck->pubkey.z, mp_one, eck->pubkey.z), CRYPT_OK);

		/* Check k = 0, k = -1, k = order */
		ASSERT_EQ(ltc_mp.copy(eck->k, saved_k), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(order, (char *)eck->dp->order, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(prime, (char *)eck->dp->prime, 16), CRYPT_OK);

		ASSERT_EQ(ltc_mp.set_int(eck->k, 0), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);

		ASSERT_EQ(ltc_mp.set_int(eck->k, 1), CRYPT_OK);
		ASSERT_EQ(ltc_mp.neg(eck->k, eck->k), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);

		ASSERT_EQ(ltc_mp.copy(order, eck->k), CRYPT_OK);
		ASSERT_EQ(dropbear_ecc_validate_priv_key(eck), DROPBEAR_FAILURE);

		/* k = 1, Q = G -> must validate (kills compare_d(k, 0) -> 1) */
		{
			ecc_key k1;
			memset(&k1, 0, sizeof(k1));
			k1.dp = eck->dp;
			ASSERT_EQ(ltc_init_multi(&k1.k, &k1.pubkey.x, &k1.pubkey.y, &k1.pubkey.z, NULL), CRYPT_OK);
			ASSERT_EQ(ltc_mp.copy(mp_one, k1.k), CRYPT_OK);
			ASSERT_EQ(ltc_mp.read_radix(k1.pubkey.x, (char *)k1.dp->Gx, 16), CRYPT_OK);
			ASSERT_EQ(ltc_mp.read_radix(k1.pubkey.y, (char *)k1.dp->Gy, 16), CRYPT_OK);
			ASSERT_EQ(ltc_mp.set_int(k1.pubkey.z, 1), CRYPT_OK);
			ASSERT_EQ(dropbear_ecc_validate_priv_key(&k1), DROPBEAR_SUCCESS);
			ltc_deinit_multi(k1.k, k1.pubkey.x, k1.pubkey.y, k1.pubkey.z, NULL);
		}

		/* k = order - 1, Q = -G = (Gx, prime - Gy, 1) -> must validate! */
		{
			ecc_key *ordm1 = m_malloc(sizeof(*ordm1));
			ASSERT_EQ(ecc_make_key_ex(NULL, dropbear_ltc_prng, ordm1, eck->dp), CRYPT_OK);
			ASSERT_EQ(ltc_mp.sub(order, mp_one, ordm1->k), CRYPT_OK);
			ASSERT_EQ(ltc_mp.read_radix(ordm1->pubkey.x, (char *)ordm1->dp->Gx, 16), CRYPT_OK);
			ASSERT_EQ(ltc_mp.read_radix(ordm1->pubkey.y, (char *)ordm1->dp->Gy, 16), CRYPT_OK);
			ASSERT_EQ(ltc_mp.sub(prime, ordm1->pubkey.y, ordm1->pubkey.y), CRYPT_OK);
			ASSERT_EQ(ltc_mp.set_int(ordm1->pubkey.z, 1), CRYPT_OK);
			ASSERT_EQ(dropbear_ecc_validate_priv_key(ordm1), DROPBEAR_SUCCESS);
			ecc_free(ordm1);
			m_free(ordm1);
		}

		ASSERT_EQ(ltc_mp.copy(saved_k, eck->k), CRYPT_OK);

		/* buf_put_ecdsa_sign / buf_ecdsa_verify checks */
		{
			buffer *empty_msg = buf_new(0);
			buffer *msg_b = buf_new(sizeof(msg));
			buffer *inner = buf_new(160);
			unsigned int hdr_ec = 4U + 19U; /* string "ecdsa-sha2-nistp384" */
			void *zero = NULL, *one = NULL;

			buf_putbytes(msg_b, msg, sizeof(msg));
			buf_setpos(msg_b, 0);

			/* NULL / truncated outer string checks on buf_ecdsa_verify */
			buf_setlen(badbuf, 3); buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);
			buf_setlen(badbuf, 4); badbuf->pos = 5;
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0);
			buf_putint(badbuf, 5);
			buf_putbyte(badbuf, 0x01);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			/* empty message */
			buf_put_ecdsa_sign(sigbuf, eck, empty_msg);
			buf_setpos(sigbuf, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(sigbuf, eck, empty_msg), DROPBEAR_SUCCESS);
			ASSERT_EQ(sigbuf->pos, sigbuf->len);

			/* non-empty message + bit flip */
			buf_setlen(sigbuf, 0);
			buf_setpos(sigbuf, 0);
			buf_put_ecdsa_sign(sigbuf, eck, msg_b);
			buf_setpos(sigbuf, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(sigbuf, eck, msg_b), DROPBEAR_SUCCESS);
			ASSERT_EQ(sigbuf->pos, sigbuf->len);

			/* wrong msg */
			msg_b->data[0] ^= 0x01;
			buf_setpos(sigbuf, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(sigbuf, eck, msg_b), DROPBEAR_FAILURE);
			msg_b->data[0] ^= 0x01;

			/* r=0, s=0, r=order, s=order wrapped as SSH string(mpint(r)||mpint(s)) */
			ASSERT_EQ(ltc_init_multi(&zero, &one, NULL), CRYPT_OK);
			ASSERT_EQ(ltc_mp.set_int(zero, 0), CRYPT_OK);
			ASSERT_EQ(ltc_mp.set_int(one, 1), CRYPT_OK);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)zero); buf_putmpint(inner, (mp_int *)one);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)one); buf_putmpint(inner, (mp_int *)zero);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)order); buf_putmpint(inner, (mp_int *)one);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)one); buf_putmpint(inner, (mp_int *)order);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			/* bad first mpint and bad second mpint (negative MSB=0x80) */
			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putint(inner, 1); buf_putbyte(inner, 0x80);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)one);
			buf_putint(inner, 1); buf_putbyte(inner, 0x80);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			/* Truncated < 4B mpint lengths in r and s must return DROPBEAR_FAILURE, not exit */
			buf_setlen(inner, 2); inner->data[0] = 0; inner->data[1] = 1;
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)one);
			buf_putbyte(inner, 0x00); buf_putbyte(inner, 0x02);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			/* Non-minimal leading zero in r and s */
			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putint(inner, 2); buf_putbyte(inner, 0x00); buf_putbyte(inner, 0x01);
			buf_putmpint(inner, (mp_int *)one);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putmpint(inner, (mp_int *)one);
			buf_putint(inner, 2); buf_putbyte(inner, 0x00); buf_putbyte(inner, 0x01);
			buf_setlen(badbuf, 0); buf_setpos(badbuf, 0); buf_putbufstring(badbuf, inner);
			buf_setpos(badbuf, 0);
			ASSERT_EQ(buf_ecdsa_verify(badbuf, eck, msg_b), DROPBEAR_FAILURE);

			ltc_deinit_multi(zero, one, NULL);
			buf_free(empty_msg);
			buf_free(msg_b);
			buf_free(inner);
		}

		/* Direct SEC1 point bounds & buf_getmpint_strict edge cases */
		{
			buffer *ptbuf = buf_new(128);
			buffer *mpbuf = buf_new(128);
			ecc_key *pt = NULL;
			unsigned char p384_raw[97];
			mp_int *mp_p = NULL, *mp_b = NULL, *mp_exp = NULL, *mp_y = NULL, *mp_val = NULL;
			mp_int *mp_lhs = NULL, *mp_rhs = NULL;
			size_t written = 0;

			m_mp_alloc_init_multi(&mp_p, &mp_b, &mp_exp, &mp_y, &mp_val, &mp_lhs, &mp_rhs, NULL);
			ASSERT_EQ(mp_read_radix(mp_p, (char *)ecc_curve_nistp384.dp->prime, 16), CRYPT_OK);
			ASSERT_EQ(mp_read_radix(mp_b, (char *)ecc_curve_nistp384.dp->B, 16), CRYPT_OK);

			/* P-384 has p == 3 (mod 4), so y = b^((p+1)/4) mod p satisfies y^2 == b (mod p) */
			ASSERT_EQ(mp_add_d(mp_p, 1, mp_exp), CRYPT_OK);
			ASSERT_EQ(mp_div_2d(mp_exp, 2, mp_exp, NULL), CRYPT_OK);
			ASSERT_EQ(mp_exptmod(mp_b, mp_exp, mp_p, mp_y), CRYPT_OK);
			ASSERT_EQ(mp_sqrmod(mp_y, mp_p, mp_lhs), CRYPT_OK);
			ASSERT_EQ(mp_mod(mp_b, mp_p, mp_rhs), CRYPT_OK);
			ASSERT_EQ(mp_cmp(mp_lhs, mp_rhs), LTC_MP_EQ);

			/* NULL and empty buffer checks */
			ASSERT_TRUE(buf_get_ecc_raw_pubkey(NULL, &ecc_curve_nistp384) == NULL);
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(NULL, &ecc_curve_nistp384) == NULL);
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(ptbuf, NULL) == NULL);
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);

			/* (0, sqrt(b)): valid for signature verification, rejected by legacy ECDH x==0 check */
			memset(p384_raw, 0, sizeof(p384_raw));
			p384_raw[0] = 0x04;
			ASSERT_EQ(mp_to_ubin(mp_y, p384_raw + 1 + 48 + (48 - mp_ubin_size(mp_y)),
				(size_t)mp_ubin_size(mp_y), &written), CRYPT_OK);
			buf_putbytes(ptbuf, p384_raw, sizeof(p384_raw));
			pt = buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384);
			ASSERT_TRUE(pt != NULL);
			ecc_free(pt); m_free(pt);
			ASSERT_TRUE(buf_get_ecc_raw_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);

			/* (Gx, Gy): valid for BOTH buf_get_ecc_raw_pubkey and buf_get_ecc_sig_pubkey */
			ASSERT_EQ(mp_read_radix(mp_val, (char *)ecc_curve_nistp384.dp->Gx, 16), CRYPT_OK);
			ASSERT_EQ(mp_read_radix(mp_lhs, (char *)ecc_curve_nistp384.dp->Gy, 16), CRYPT_OK);
			memset(p384_raw, 0, sizeof(p384_raw));
			p384_raw[0] = 0x04;
			ASSERT_EQ(mp_to_ubin(mp_val, p384_raw + 1 + (48 - mp_ubin_size(mp_val)),
				(size_t)mp_ubin_size(mp_val), &written), CRYPT_OK);
			ASSERT_EQ(mp_to_ubin(mp_lhs, p384_raw + 1 + 48 + (48 - mp_ubin_size(mp_lhs)),
				(size_t)mp_ubin_size(mp_lhs), &written), CRYPT_OK);
			buf_setlen(ptbuf, 0); buf_setpos(ptbuf, 0);
			buf_putbytes(ptbuf, p384_raw, sizeof(p384_raw));
			pt = buf_get_ecc_raw_pubkey(ptbuf, &ecc_curve_nistp384);
			ASSERT_TRUE(pt != NULL);
			ecc_free(pt); m_free(pt);
			pt = buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384);
			ASSERT_TRUE(pt != NULL);
			ecc_free(pt); m_free(pt);

			/* Off-curve (Gx, 1) -> must fail */
			memset(p384_raw + 1 + 48, 0, 48);
			p384_raw[sizeof(p384_raw) - 1] = 0x01;
			buf_setlen(ptbuf, 0); buf_setpos(ptbuf, 0);
			buf_putbytes(ptbuf, p384_raw, sizeof(p384_raw));
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);

			/* Non-canonical x == p (with valid y = sqrt(b)) -> must fail */
			memset(p384_raw, 0, sizeof(p384_raw));
			p384_raw[0] = 0x04;
			ASSERT_EQ(mp_to_ubin(mp_p, p384_raw + 1 + (48 - mp_ubin_size(mp_p)),
				(size_t)mp_ubin_size(mp_p), &written), CRYPT_OK);
			ASSERT_EQ(mp_to_ubin(mp_y, p384_raw + 1 + 48 + (48 - mp_ubin_size(mp_y)),
				(size_t)mp_ubin_size(mp_y), &written), CRYPT_OK);
			buf_setlen(ptbuf, 0); buf_setpos(ptbuf, 0);
			buf_putbytes(ptbuf, p384_raw, sizeof(p384_raw));
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);
			ASSERT_TRUE(buf_get_ecc_raw_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);

			/* Non-canonical y == p (with valid x = Gx) -> must fail */
			memset(p384_raw, 0, sizeof(p384_raw));
			p384_raw[0] = 0x04;
			ASSERT_EQ(mp_to_ubin(mp_val, p384_raw + 1 + (48 - mp_ubin_size(mp_val)),
				(size_t)mp_ubin_size(mp_val), &written), CRYPT_OK);
			ASSERT_EQ(mp_to_ubin(mp_p, p384_raw + 1 + 48 + (48 - mp_ubin_size(mp_p)),
				(size_t)mp_ubin_size(mp_p), &written), CRYPT_OK);
			buf_setlen(ptbuf, 0); buf_setpos(ptbuf, 0);
			buf_putbytes(ptbuf, p384_raw, sizeof(p384_raw));
			ASSERT_TRUE(buf_get_ecc_sig_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);
			ASSERT_TRUE(buf_get_ecc_raw_pubkey(ptbuf, &ecc_curve_nistp384) == NULL);

			/* Direct buf_getmpint_strict unit checks */
			ASSERT_EQ(buf_getmpint_strict(NULL, mp_val, 49), DROPBEAR_FAILURE);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, NULL, 49), DROPBEAR_FAILURE);
			buf_setlen(mpbuf, 3); buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);
			buf_setlen(mpbuf, 4); mpbuf->pos = 5;
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			/* Canonical zero (RFC 4251 section 5: len == 0 -> 0), len > max_bytes, len > remaining */
			mp_set_ul(mp_val, 7UL);
			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 0); buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_SUCCESS);
			ASSERT_EQ(mpbuf->pos, mpbuf->len);
			ASSERT_EQ(mp_cmp_d(mp_val, 0), LTC_MP_EQ);

			mp_set_ul(mp_val, 9UL);
			buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 0), DROPBEAR_SUCCESS);
			ASSERT_EQ(mp_cmp_d(mp_val, 0), LTC_MP_EQ);

			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 50);
			for (written = 0; written < 50; written++) {
				buf_putbyte(mpbuf, 0x01);
			}
			buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 5); buf_putbyte(mpbuf, 0x01); buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			/* Negative MSB, non-minimal 1-byte zero, non-minimal leading zero (0x00, 0x7f) */
			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 1); buf_putbyte(mpbuf, 0x80); buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 1); buf_putbyte(mpbuf, 0x00); buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 2); buf_putbyte(mpbuf, 0x00); buf_putbyte(mpbuf, 0x7f);
			buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 49), DROPBEAR_FAILURE);

			/* Valid minimal encoding: (0x00, 0x80) == 128 and (0x01) == 1 */
			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 2); buf_putbyte(mpbuf, 0x00); buf_putbyte(mpbuf, 0x80);
			buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 2), DROPBEAR_SUCCESS);
			ASSERT_EQ(mpbuf->pos, mpbuf->len);
			ASSERT_EQ(mp_cmp_d(mp_val, 128), LTC_MP_EQ);

			buf_setlen(mpbuf, 0); buf_setpos(mpbuf, 0);
			buf_putint(mpbuf, 1); buf_putbyte(mpbuf, 0x01);
			buf_setpos(mpbuf, 0);
			ASSERT_EQ(buf_getmpint_strict(mpbuf, mp_val, 1), DROPBEAR_SUCCESS);
			ASSERT_EQ(mp_cmp_d(mp_val, 1), LTC_MP_EQ);

			m_mp_free_multi(&mp_p, &mp_b, &mp_exp, &mp_y, &mp_val, &mp_lhs, &mp_rhs, NULL);
			buf_free(ptbuf);
			buf_free(mpbuf);
		}

		/* Valid (r, s) modified ONLY with non-minimal leading 0x00 on r or s -> fail */
		{
			buffer *valsig = buf_new(200);
			buffer *inner = buf_new(160);
			buffer *nonmin = buf_new(160);
			buffer *msg_b = buf_new(sizeof(msg));
			unsigned int hdr_ec = 4U + 19U;
			int got_r = 0, got_s = 0, tries;

			buf_putbytes(msg_b, msg, sizeof(msg));
			for (tries = 0; tries < 32 && !(got_r && got_s); tries++) {
				unsigned int rl, sl, rstart, sstart;
				buf_setlen(valsig, 0); buf_setpos(valsig, 0);
				buf_put_ecdsa_sign(valsig, eck, msg_b);
				buf_setpos(valsig, hdr_ec + 4U);
				rl = buf_getint(valsig);
				rstart = valsig->pos;
				buf_incrpos(valsig, rl);
				sl = buf_getint(valsig);
				sstart = valsig->pos;

				if (!got_r && rl > 0U && valsig->data[rstart] != 0x00U) {
					buf_setlen(inner, 0); buf_setpos(inner, 0);
					buf_putint(inner, rl + 1U);
					buf_putbyte(inner, 0x00);
					buf_putbytes(inner, valsig->data + rstart, rl);
					buf_putint(inner, sl);
					buf_putbytes(inner, valsig->data + sstart, sl);
					buf_setlen(nonmin, 0); buf_setpos(nonmin, 0);
					buf_putbufstring(nonmin, inner);
					buf_setpos(nonmin, 0);
					ASSERT_EQ(buf_ecdsa_verify(nonmin, eck, msg_b),
						DROPBEAR_FAILURE);
					got_r = 1;
				}
				if (!got_s && sl > 0U && valsig->data[sstart] != 0x00U) {
					buf_setlen(inner, 0); buf_setpos(inner, 0);
					buf_putint(inner, rl);
					buf_putbytes(inner, valsig->data + rstart, rl);
					buf_putint(inner, sl + 1U);
					buf_putbyte(inner, 0x00);
					buf_putbytes(inner, valsig->data + sstart, sl);
					buf_setlen(nonmin, 0); buf_setpos(nonmin, 0);
					buf_putbufstring(nonmin, inner);
					buf_setpos(nonmin, 0);
					ASSERT_EQ(buf_ecdsa_verify(nonmin, eck, msg_b),
						DROPBEAR_FAILURE);
					got_s = 1;
				}
			}
			ASSERT_TRUE(got_r && got_s);

			/* Canonical zero r == 0 or s == 0 (len == 0) must still fail in buf_ecdsa_verify */
			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putint(inner, 0);
			buf_putint(inner, 1); buf_putbyte(inner, 0x01);
			buf_setlen(nonmin, 0); buf_setpos(nonmin, 0);
			buf_putbufstring(nonmin, inner);
			buf_setpos(nonmin, 0);
			ASSERT_EQ(buf_ecdsa_verify(nonmin, eck, msg_b), DROPBEAR_FAILURE);

			buf_setlen(inner, 0); buf_setpos(inner, 0);
			buf_putint(inner, 1); buf_putbyte(inner, 0x01);
			buf_putint(inner, 0);
			buf_setlen(nonmin, 0); buf_setpos(nonmin, 0);
			buf_putbufstring(nonmin, inner);
			buf_setpos(nonmin, 0);
			ASSERT_EQ(buf_ecdsa_verify(nonmin, eck, msg_b), DROPBEAR_FAILURE);

			buf_free(valsig);
			buf_free(inner);
			buf_free(nonmin);
			buf_free(msg_b);
		}

		ltc_deinit_multi(saved_k, order, prime, mp_one, NULL);

		/* Direct buf_ecdsa_verify outer framing checks */
		{
			buffer *msg_b = buf_new(sizeof(msg));
			buffer *ecsig = buf_new(256);
			unsigned int slen;
			unsigned int hdr_ec = 4U + 19U; /* string "ecdsa-sha2-nistp384" */

			buf_putbytes(msg_b, msg, sizeof(msg));
			buf_setpos(msg_b, 0);
			buf_put_ecdsa_sign(ecsig, eck, msg_b);
			buf_setpos(ecsig, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(ecsig, eck, msg_b), DROPBEAR_SUCCESS);
			ASSERT_EQ(ecsig->pos, ecsig->len);

			/* Corrupt ECDSA signature bytes */
			ecsig->data[ecsig->len - 1U] ^= 0x01;
			buf_setpos(ecsig, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(ecsig, eck, msg_b), DROPBEAR_FAILURE);
			ecsig->data[ecsig->len - 1U] ^= 0x01;

			/* sig_len > buf->len - sig_pos */
			buf_setpos(ecsig, hdr_ec);
			slen = buf_getint(ecsig);
			ecsig->data[hdr_ec + 3U] += 1U;
			buf_setpos(ecsig, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(ecsig, eck, msg_b), DROPBEAR_FAILURE);
			ecsig->data[hdr_ec + 3U] -= 1U;

			/* Trailing byte inside sigview (sigview.pos != sigview.len) */
			buf_setpos(ecsig, hdr_ec);
			buf_putint(ecsig, slen + 1U);
			buf_setpos(ecsig, ecsig->len);
			buf_putbyte(ecsig, 0x00);
			buf_setpos(ecsig, hdr_ec);
			ASSERT_EQ(buf_ecdsa_verify(ecsig, eck, msg_b), DROPBEAR_FAILURE);

			buf_free(ecsig);
			buf_free(msg_b);
		}
		buf_free(sigbuf);
		buf_free(badbuf);
		ecc_free(eck);
		m_free(eck);
	}
#endif
}

static void test_kats_and_draft01(void) {
	const char *fox = "The quick brown fox jumps over the lazy dog.";
	buffer *msg = buf_new((unsigned int)strlen(fox));

	tests_run++;
	buf_putbytes(msg, (const unsigned char *)fox, (unsigned int)strlen(fox));

	/* RFC 10073 id-MLDSA44-Ed25519-SHA512 */
#if DROPBEAR_MLDSA44_ED25519
	{
		buffer *pk_raw = decode_b64_buf(B64_RFC44_SSH_PK);
		buffer *sk_raw = decode_b64_buf(B64_RFC44_SSH_SK);
		buffer *sig_raw = decode_b64_buf(B64_RFC44_SSH_SIG);
		buffer *sig_outer = wrap_outer_buf(sig_raw);
		sign_key *pubk = new_sign_key();
		sign_key *privk = new_sign_key();
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;
		buffer *out_pk = buf_new(MAX_PUBKEY_SIZE);
		buffer *out_sk = buf_new(MAX_PRIVKEY_SIZE);
		buffer *signed_buf = buf_new(MAX_SIG_SIZE + 8U);

		ASSERT_EQ(buf_get_pub_key(pk_raw, pubk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		ASSERT_EQ(buf_verify(sig_outer, pubk, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg),
			DROPBEAR_SUCCESS);

		kt = DROPBEAR_SIGNKEY_ANY;
		ASSERT_EQ(buf_get_priv_key(sk_raw, privk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA44_ED25519);

		buf_put_mldsa44_ed25519_pub_key(out_pk, privk->mldsa44_ed25519_key);
		expect_buf_eq(out_pk, pk_raw);
		buf_put_priv_key(out_sk, privk, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		expect_buf_eq(out_sk, sk_raw);

		buf_put_sign(signed_buf, privk, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg);
		buf_setpos(signed_buf, 0);
		ASSERT_EQ(buf_verify(signed_buf, pubk, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg),
			DROPBEAR_SUCCESS);

		sign_key_free(pubk);
		sign_key_free(privk);
		buf_free(pk_raw);
		buf_free(sk_raw);
		buf_free(sig_raw);
		buf_free(sig_outer);
		buf_free(out_pk);
		buf_free(out_sk);
		buf_free(signed_buf);
	}

	/* draft-ietf-sshm-composite-sigs-01 ssh-mldsa44-ed25519 Example Key */
	{
		buffer *pk_raw = decode_b64_buf(B64_DRAFT01_44_PK);
		buffer *sk_raw = decode_b64_buf(B64_DRAFT01_44_SK);
		sign_key *privk = new_sign_key();
		sign_key *rtk = NULL;
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;
		buffer *out_pk = buf_new(MAX_PUBKEY_SIZE);
		buffer *out_sk = buf_new(MAX_PRIVKEY_SIZE);
		char path[512];

		ASSERT_EQ(buf_get_priv_key(sk_raw, privk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		privk->type = kt;
		buf_put_mldsa44_ed25519_pub_key(out_pk, privk->mldsa44_ed25519_key);
		expect_buf_eq(out_pk, pk_raw);
		buf_put_priv_key(out_sk, privk, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		expect_buf_eq(out_sk, sk_raw);

		make_tmp_path(path, sizeof(path), "draft44_ossh");
		ASSERT_EQ(import_write(path, privk, NULL, KEYFILE_OPENSSH), 1);
		rtk = import_read(path, NULL, KEYFILE_OPENSSH);
		unlink(path);
		ASSERT_TRUE(rtk != NULL && rtk->type == DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		buf_setlen(out_sk, 0);
		buf_setpos(out_sk, 0);
		buf_put_priv_key(out_sk, rtk, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
		expect_buf_eq(out_sk, sk_raw);

		sign_key_free(rtk);
		sign_key_free(privk);
		buf_free(pk_raw);
		buf_free(sk_raw);
		buf_free(out_pk);
		buf_free(out_sk);
	}
#else
	/* When DROPBEAR_MLDSA44_ED25519 == 0, ssh-mldsa44-ed25519 must be rejected cleanly */
	{
		buffer *pk44 = decode_b64_buf(B64_DRAFT01_44_PK);
		sign_key *pubk = new_sign_key();
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;

		ASSERT_EQ(signkey_type_from_name("ssh-mldsa44-ed25519",
			(unsigned int)(sizeof("ssh-mldsa44-ed25519") - 1)), DROPBEAR_SIGNKEY_NONE);
		ASSERT_EQ(signature_type_from_name("ssh-mldsa44-ed25519",
			(unsigned int)(sizeof("ssh-mldsa44-ed25519") - 1)), DROPBEAR_SIGNATURE_NONE);
		ASSERT_EQ(buf_get_pub_key(pk44, pubk, &kt), DROPBEAR_FAILURE);

		sign_key_free(pubk);
		buf_free(pk44);
	}
#endif /* DROPBEAR_MLDSA44_ED25519 */

#if DROPBEAR_MLDSA87_P384
	/* RFC 10073 id-MLDSA87-ECDSA-P384-SHA512 */
	{
		buffer *pk_raw = decode_b64_buf(B64_RFC87_SSH_PK);
		buffer *sk_raw = decode_b64_buf(B64_RFC87_SSH_SK);
		buffer *sig_raw = decode_b64_buf(B64_RFC87_SSH_SIG);
		buffer *sig_outer = wrap_outer_buf(sig_raw);
		sign_key *pubk = new_sign_key();
		sign_key *privk = new_sign_key();
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;
		buffer *out_pk = buf_new(MAX_PUBKEY_SIZE);
		buffer *out_sk = buf_new(MAX_PRIVKEY_SIZE);
		buffer *signed_buf = buf_new(MAX_SIG_SIZE + 8U);

		ASSERT_EQ(buf_get_pub_key(pk_raw, pubk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA87_P384);
		ASSERT_EQ(buf_verify(sig_outer, pubk, DROPBEAR_SIGNATURE_MLDSA87_P384, msg),
			DROPBEAR_SUCCESS);

		kt = DROPBEAR_SIGNKEY_ANY;
		ASSERT_EQ(buf_get_priv_key(sk_raw, privk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA87_P384);

		buf_put_mldsa87_p384_pub_key(out_pk, privk->mldsa87_p384_key);
		expect_buf_eq(out_pk, pk_raw);
		buf_put_priv_key(out_sk, privk, DROPBEAR_SIGNKEY_MLDSA87_P384);
		expect_buf_eq(out_sk, sk_raw);

		buf_put_sign(signed_buf, privk, DROPBEAR_SIGNATURE_MLDSA87_P384, msg);
		buf_setpos(signed_buf, 0);
		ASSERT_EQ(buf_verify(signed_buf, pubk, DROPBEAR_SIGNATURE_MLDSA87_P384, msg),
			DROPBEAR_SUCCESS);

		sign_key_free(pubk);
		sign_key_free(privk);
		buf_free(pk_raw);
		buf_free(sk_raw);
		buf_free(sig_raw);
		buf_free(sig_outer);
		buf_free(out_pk);
		buf_free(out_sk);
		buf_free(signed_buf);
	}

	/* draft-ietf-sshm-composite-sigs-01 ssh-mldsa87-p384 Example Key */
	{
		buffer *pk_raw = decode_b64_buf(B64_DRAFT01_87_PK);
		buffer *sk_raw = decode_b64_buf(B64_DRAFT01_87_SK);
		sign_key *privk = new_sign_key();
		sign_key *rtk = NULL;
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;
		buffer *out_pk = buf_new(MAX_PUBKEY_SIZE);
		buffer *out_sk = buf_new(MAX_PRIVKEY_SIZE);
		char path[512];

		ASSERT_EQ(buf_get_priv_key(sk_raw, privk, &kt), DROPBEAR_SUCCESS);
		ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA87_P384);
		privk->type = kt;
		buf_put_mldsa87_p384_pub_key(out_pk, privk->mldsa87_p384_key);
		expect_buf_eq(out_pk, pk_raw);
		buf_put_priv_key(out_sk, privk, DROPBEAR_SIGNKEY_MLDSA87_P384);
		expect_buf_eq(out_sk, sk_raw);

		make_tmp_path(path, sizeof(path), "draft87_ossh");
		ASSERT_EQ(import_write(path, privk, NULL, KEYFILE_OPENSSH), 1);
		rtk = import_read(path, NULL, KEYFILE_OPENSSH);
		unlink(path);
		ASSERT_TRUE(rtk != NULL && rtk->type == DROPBEAR_SIGNKEY_MLDSA87_P384);
		buf_setlen(out_sk, 0);
		buf_setpos(out_sk, 0);
		buf_put_priv_key(out_sk, rtk, DROPBEAR_SIGNKEY_MLDSA87_P384);
		expect_buf_eq(out_sk, sk_raw);

		sign_key_free(rtk);
		sign_key_free(privk);
		buf_free(pk_raw);
		buf_free(sk_raw);
		buf_free(out_pk);
		buf_free(out_sk);
	}
#else
	/* When DROPBEAR_MLDSA87_P384 == 0, ssh-mldsa87-p384 must be rejected cleanly */
	{
		buffer *pk87 = decode_b64_buf(B64_DRAFT01_87_PK);
		sign_key *pubk = new_sign_key();
		enum signkey_type kt = DROPBEAR_SIGNKEY_ANY;

		ASSERT_EQ(signkey_type_from_name("ssh-mldsa87-p384",
			(unsigned int)(sizeof("ssh-mldsa87-p384") - 1)), DROPBEAR_SIGNKEY_NONE);
		ASSERT_EQ(signature_type_from_name("ssh-mldsa87-p384",
			(unsigned int)(sizeof("ssh-mldsa87-p384") - 1)), DROPBEAR_SIGNATURE_NONE);
		ASSERT_EQ(buf_get_pub_key(pk87, pubk, &kt), DROPBEAR_FAILURE);

		sign_key_free(pubk);
		buf_free(pk87);
	}
#endif

	buf_free(msg);
}

#if DROPBEAR_COMPSIG_DEP
static void test_buf_verify_outer_framing(sign_key *pubonly, const buffer *sigwire,
	enum signature_type sigtype, const buffer *msg) {
	buffer *tmp = buf_new(sigwire->len + 16U);
	unsigned int orig_blob_len;

	buf_setpos((buffer *)sigwire, 0);
	orig_blob_len = buf_getint((buffer *)sigwire);

	/* NULL guards & pos > len & < 4B remaining */
	ASSERT_EQ(buf_verify(NULL, pubonly, sigtype, msg), DROPBEAR_FAILURE);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, NULL, sigtype, msg), DROPBEAR_FAILURE);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, NULL), DROPBEAR_FAILURE);

	buf_setlen(tmp, 3); buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);
	buf_setlen(tmp, 4); tmp->pos = 5;
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* blob_len > remaining */
	buf_setlen(tmp, 0); buf_setpos(tmp, 0);
	buf_putbytes(tmp, sigwire->data, sigwire->len);
	buf_setpos(tmp, 0);
	buf_putint(tmp, orig_blob_len + 1U);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* blob_len < 4 */
	buf_setpos(tmp, 0);
	buf_putint(tmp, 3U);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* type_name_len > blob_end - buf->pos (blob_len = 4 leaves 0 bytes for name) */
	buf_setpos(tmp, 0);
	buf_putint(tmp, 4U);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* blob_len 1 byte shorter than valid inner signature */
	buf_setlen(tmp, sigwire->len - 1U);
	buf_setpos(tmp, 0);
	buf_putint(tmp, orig_blob_len - 1U);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* blob_len 1 byte longer (extra trailing byte inside outer blob) */
	buf_setlen(tmp, 0); buf_setpos(tmp, 0);
	buf_putbytes(tmp, sigwire->data, sigwire->len);
	buf_putbyte(tmp, 0x00);
	buf_setpos(tmp, 0);
	buf_putint(tmp, orig_blob_len + 1U);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_FAILURE);

	/* Valid blob followed by extra byte AFTER blob_end -> succeeds & stops at blob_end */
	buf_setlen(tmp, 0); buf_setpos(tmp, 0);
	buf_putbytes(tmp, sigwire->data, sigwire->len);
	buf_putbyte(tmp, 0xA5);
	buf_setpos(tmp, 0);
	ASSERT_EQ(buf_verify(tmp, pubonly, sigtype, msg), DROPBEAR_SUCCESS);
	ASSERT_EQ(tmp->pos, sigwire->len);

	buf_free(tmp);
}
#endif /* DROPBEAR_COMPSIG_DEP */

#if DROPBEAR_MLDSA44_ED25519
static void test_mldsa44_ed25519_full(void) {
	unsigned int namelen = 0;
	const char *name = NULL;
	sign_key *key = NULL;
	sign_key *pubonly = NULL;
	buffer *msg = buf_new(16);
	buffer *pubwire = buf_new(SSH_STRING_LEN(MAX_PUBKEY_SIZE));
	buffer *privwire = buf_new(MAX_PRIVKEY_SIZE);
	buffer *sigwire = buf_new(SSH_STRING_LEN(MAX_SIG_SIZE));
	buffer *mut = buf_new(SSH_STRING_LEN(MAX_SIG_SIZE) + 64U);
	dropbear_mldsa44_ed25519_key tmpk;
	char db_path[512], ossh_path[512];
	sign_key *loaded_db = NULL, *loaded_ossh = NULL;
	enum signkey_type kt;

	tests_run++;
	buf_putbytes(msg, (const unsigned char *)"composite-44-msg", 16);

	/* signkey type/name mappings */
	name = signkey_name_from_type(DROPBEAR_SIGNKEY_MLDSA44_ED25519, &namelen);
	ASSERT_EQ(namelen, COMPSIG_SIG_NAME_44_ED25519_LEN);
	ASSERT_EQ(strcmp(name, COMPSIG_SIG_NAME_44_ED25519), 0);
	ASSERT_EQ(signkey_type_from_name(COMPSIG_SIG_NAME_44_ED25519,
		COMPSIG_SIG_NAME_44_ED25519_LEN), DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	name = signature_name_from_type(DROPBEAR_SIGNATURE_MLDSA44_ED25519, &namelen);
	ASSERT_EQ(strcmp(name, COMPSIG_SIG_NAME_44_ED25519), 0);
	ASSERT_EQ(signature_type_from_name(COMPSIG_SIG_NAME_44_ED25519,
		COMPSIG_SIG_NAME_44_ED25519_LEN), DROPBEAR_SIGNATURE_MLDSA44_ED25519);
	ASSERT_EQ(signkey_type_from_signature(DROPBEAR_SIGNATURE_MLDSA44_ED25519),
		DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	ASSERT_EQ(signature_type_from_signkey(DROPBEAR_SIGNKEY_MLDSA44_ED25519),
		DROPBEAR_SIGNATURE_MLDSA44_ED25519);
	ASSERT_EQ(signkey_generate_get_bits(DROPBEAR_SIGNKEY_MLDSA44_ED25519, 0), 0);

	/* gensignkey + import_read/write Dropbear + OpenSSH */
	make_tmp_path(db_path, sizeof(db_path), "gen44_db");
	make_tmp_path(ossh_path, sizeof(ossh_path), "gen44_ossh");
	unlink(db_path);
	unlink(ossh_path);

	ASSERT_EQ(signkey_generate(DROPBEAR_SIGNKEY_MLDSA44_ED25519, 0, db_path, 0),
		DROPBEAR_SUCCESS);
	/* skip_exist=1 when already exists succeeds silently */
	ASSERT_EQ(signkey_generate(DROPBEAR_SIGNKEY_MLDSA44_ED25519, 0, db_path, 1),
		DROPBEAR_SUCCESS);

	loaded_db = import_read(db_path, NULL, KEYFILE_DROPBEAR);
	ASSERT_TRUE(loaded_db != NULL && loaded_db->type == DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	ASSERT_TRUE(signkey_key_ptr(loaded_db, DROPBEAR_SIGNKEY_MLDSA44_ED25519)
		== (void **)&loaded_db->mldsa44_ed25519_key);

	ASSERT_EQ(import_write(ossh_path, loaded_db, NULL, KEYFILE_OPENSSH), 1);
	loaded_ossh = import_read(ossh_path, NULL, KEYFILE_OPENSSH);
	ASSERT_TRUE(loaded_ossh != NULL && loaded_ossh->type == DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	ASSERT_EQ(memcmp(loaded_db->mldsa44_ed25519_key->mldsa_pk,
		loaded_ossh->mldsa44_ed25519_key->mldsa_pk, MLDSA44_PK_LEN), 0);

	/* Strict openssh_read framing guards */
	{
		buffer *pemraw = read_ossh_pem_raw(ossh_path);
		buffer *corrupt = buf_new(pemraw->len + 16U);
		char bad_path[512];
		unsigned int pos = 15U; /* "openssh-key-v1\0" */
		unsigned int pub_pos, pub_len, priv_pos, priv_len;
		int k;

		make_tmp_path(bad_path, sizeof(bad_path), "bad_ossh");
		for (k = 0; k < 3; k++) {
			buf_setpos(pemraw, pos);
			pos += 4U + buf_getint(pemraw);
		}
		pub_pos = pos + 4U; /* skip nkeys */
		buf_setpos(pemraw, pub_pos);
		pub_len = buf_getint(pemraw);
		priv_pos = pub_pos + 4U + pub_len;
		buf_setpos(pemraw, priv_pos);
		priv_len = buf_getint(pemraw);

		/* 1) Truncated < 4B outer pubkey length */
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, pemraw->data, pub_pos + 3U);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 2) ulen > remaining outer pubkey length */
		buf_setlen(corrupt, 0); buf_setpos(corrupt, 0);
		buf_putbytes(corrupt, pemraw->data, pemraw->len);
		buf_setpos(corrupt, pub_pos);
		buf_putint(corrupt, pemraw->len - pub_pos + 1U);
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 3) Outer pubkey trailing byte (blobbuf->pos != blobbuf->len) */
		buf_setlen(corrupt, 0); buf_setpos(corrupt, 0);
		buf_putbytes(corrupt, pemraw->data, pemraw->len);
		buf_setpos(corrupt, pub_pos);
		buf_putint(corrupt, pub_len + 1U);
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 4) Truncated < 4B private length */
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, pemraw->data, priv_pos + 3U);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 5) private_len != remaining (both +1 and -1) */
		buf_setlen(corrupt, 0); buf_setpos(corrupt, 0);
		buf_putbytes(corrupt, pemraw->data, pemraw->len);
		buf_setpos(corrupt, priv_pos);
		buf_putint(corrupt, priv_len + 1U);
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		buf_setpos(corrupt, priv_pos);
		buf_putint(corrupt, priv_len - 1U);
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 6) < 8B checkints (private_len == 4, matching remaining 4B) */
		buf_setlen(corrupt, 0); buf_setpos(corrupt, 0);
		buf_putbytes(corrupt, pemraw->data, priv_pos);
		buf_putint(corrupt, 4U);
		buf_putint(corrupt, 0x11223344U);
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		/* 7) check1 != check2 */
		buf_setlen(corrupt, 0); buf_setpos(corrupt, 0);
		buf_putbytes(corrupt, pemraw->data, pemraw->len);
		corrupt->data[priv_pos + 4U] ^= 0x01;
		unlink(bad_path);
		write_ossh_pem_raw(bad_path, corrupt->data, corrupt->len);
		ASSERT_TRUE(import_read(bad_path, NULL, KEYFILE_OPENSSH) == NULL);

		unlink(bad_path);
		buf_burn_free(corrupt);
		buf_burn_free(pemraw);
	}

	unlink(db_path);
	unlink(ossh_path);
	sign_key_free(loaded_ossh);
	loaded_ossh = NULL;

	/* Re-export Dropbear format via import_write */
	ASSERT_EQ(import_write(db_path, loaded_db, NULL, KEYFILE_DROPBEAR), 1);
	key = import_read(db_path, NULL, KEYFILE_DROPBEAR);
	unlink(db_path);
	ASSERT_TRUE(key != NULL && key->type == DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	sign_key_free(loaded_db);

	/* Pubkey/privkey/sig roundtrip through signkey layer */
	buf_put_pub_key(pubwire, key, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	buf_put_priv_key(privwire, key, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	buf_put_sign(sigwire, key, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg);

	pubonly = new_sign_key();
	buf_setpos(pubwire, 4); /* buf_get_pub_key skips outer length written by buf_put_pub_key */
	kt = DROPBEAR_SIGNKEY_ANY;
	ASSERT_EQ(buf_get_pub_key(pubwire, pubonly, &kt), DROPBEAR_SUCCESS);
	ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA44_ED25519);
	ASSERT_EQ(pubonly->mldsa44_ed25519_key->has_priv, 0);

	/* cmp_base64_key check */
	{
		unsigned long b64len = BASE64_ENC_LEN(pubwire->len) + 4U;
		buffer *line = buf_new((unsigned int)b64len);
		char *fp = NULL;
		ASSERT_EQ(base64_encode(pubwire->data + 4, pubwire->len - 4,
			line->data, &b64len), CRYPT_OK);
		buf_setlen(line, (unsigned int)b64len);
		buf_setpos(line, 0);
		ASSERT_EQ(cmp_base64_key(pubwire->data + 4, pubwire->len - 4,
			(const unsigned char *)COMPSIG_SIG_NAME_44_ED25519,
			COMPSIG_SIG_NAME_44_ED25519_LEN, line, &fp), DROPBEAR_SUCCESS);
		ASSERT_TRUE(fp != NULL);
		m_free(fp);
		buf_free(line);
	}

	buf_setpos(sigwire, 0);
	ASSERT_EQ(buf_verify(sigwire, pubonly, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg),
		DROPBEAR_SUCCESS);
	ASSERT_EQ(sigwire->pos, sigwire->len);

	/* Negative tests on mldsa44_ed25519_key_free(NULL) */
	mldsa44_ed25519_key_free(NULL);

	/* Negative/boundary tests on buf_get_mldsa44_ed25519_pub_key */
	memset(&tmpk, 0xAA, sizeof(tmpk));
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(NULL, &tmpk), DROPBEAR_FAILURE);
	buf_setpos(privwire, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(privwire, NULL), DROPBEAR_FAILURE);

	/* pos > len and < 4 bytes */
	buf_setlen(mut, 4);
	mut->pos = 5;
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	buf_setlen(mut, 3);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* wrong alg name char, length, truncated, and adversarial rawlen lookalike payloads */
	memset(&tmpk, 0xAA, sizeof(tmpk));
	build_mldsa44_pub_wire(mut, "ssh-mldsa44-ed25518", 19, MLDSA44_ED25519_RAW_PUB_LEN,
		key->mldsa44_ed25519_key->mldsa_pk, key->mldsa44_ed25519_key->ed25519.pub);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.has_priv, 0);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);

	/* Crafted algname of wrong length whose body starts with valid rawlen + pub bytes */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putint(mut, MLDSA44_ED25519_RAW_PUB_LEN);
	buf_putint(mut, MLDSA44_ED25519_RAW_PUB_LEN);
	buf_putbytes(mut, key->mldsa44_ed25519_key->mldsa_pk, MLDSA44_PK_LEN);
	buf_putbytes(mut, key->mldsa44_ed25519_key->ed25519.pub, ED25519_KEY_LEN);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Truncated string whose declared length IS exact COMPSIG_SIG_NAME_44_ED25519_LEN (kills || -> &&) */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putint(mut, COMPSIG_SIG_NAME_44_ED25519_LEN);
	buf_putbytes(mut, (const unsigned char *)"ssh-ml", 6);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Crafted 19B wrong algname whose first 4 bytes encode MLDSA44_ED25519_RAW_PUB_LEN */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putint(mut, COMPSIG_SIG_NAME_44_ED25519_LEN);
	buf_putint(mut, MLDSA44_ED25519_RAW_PUB_LEN);
	buf_putbytes(mut, (const unsigned char *)"xxxxxxxxxxxxxxx", 15);
	buf_putbytes(mut, key->mldsa44_ed25519_key->mldsa_pk, MLDSA44_PK_LEN);
	buf_putbytes(mut, key->mldsa44_ed25519_key->ed25519.pub, ED25519_KEY_LEN);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	build_mldsa44_pub_wire(mut, "ssh-mldsa44-ed25519x", 20, MLDSA44_ED25519_RAW_PUB_LEN,
		key->mldsa44_ed25519_key->mldsa_pk, key->mldsa44_ed25519_key->ed25519.pub);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 10);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* rawlen - 1, rawlen + 1, <4 before rawlen, truncated rawlen */
	build_mldsa44_pub_wire(mut, COMPSIG_SIG_NAME_44_ED25519, COMPSIG_SIG_NAME_44_ED25519_LEN,
		MLDSA44_ED25519_RAW_PUB_LEN - 1U,
		key->mldsa44_ed25519_key->mldsa_pk, key->mldsa44_ed25519_key->ed25519.pub);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	build_mldsa44_pub_wire(mut, COMPSIG_SIG_NAME_44_ED25519, COMPSIG_SIG_NAME_44_ED25519_LEN,
		MLDSA44_ED25519_RAW_PUB_LEN + 1U,
		key->mldsa44_ed25519_key->mldsa_pk, key->mldsa44_ed25519_key->ed25519.pub);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putstring(mut, COMPSIG_SIG_NAME_44_ED25519, COMPSIG_SIG_NAME_44_ED25519_LEN);
	buf_putbytes(mut, (const unsigned char *)"abc", 3);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4, pubwire->len - 5U);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Negative/boundary tests on buf_get_mldsa44_ed25519_priv_key */
	/* Bad pubkey prefix in priv_key */
	buf_setlen(mut, 3); buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4, pubwire->len - 4U);
	buf_setpos(mut, 0);
	memset(&tmpk, 0xAA, sizeof(tmpk));
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.has_priv, 0);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);

	/* privlen - 1, privlen + 1, truncated priv */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4, pubwire->len - 4U);
	buf_putint(mut, MLDSA44_ED25519_RAW_PRIV_LEN - 1U);
	buf_putbytes(mut, privwire->data + (pubwire->len - 4U) + 4U, MLDSA44_ED25519_RAW_PRIV_LEN);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4, pubwire->len - 4U);
	buf_putint(mut, MLDSA44_ED25519_RAW_PRIV_LEN + 1U);
	buf_putbytes(mut, privwire->data + (pubwire->len - 4U) + 4U, MLDSA44_ED25519_RAW_PRIV_LEN);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len - 1U);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Flip 1 bit in mldsa_seed */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[privwire->len - MLDSA44_ED25519_RAW_PRIV_LEN] ^= 0x01;
	buf_setpos(mut, 0);
	memset(&tmpk, 0xAA, sizeof(tmpk));
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.has_priv, 0);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);

	/* Flip 1 bit in mldsa_pk LAST byte & ed25519.pub LAST byte inside privwire */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[4U + COMPSIG_SIG_NAME_44_ED25519_LEN + 4U + MLDSA44_PK_LEN - 1U] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	mut->data[4U + COMPSIG_SIG_NAME_44_ED25519_LEN + 4U + MLDSA44_PK_LEN - 1U] ^= 0x01;
	mut->data[4U + COMPSIG_SIG_NAME_44_ED25519_LEN + 4U + MLDSA44_ED25519_RAW_PUB_LEN - 1U] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Flip 1 bit in ed25519_seed */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[privwire->len - 1U] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa44_ed25519_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.has_priv, 0);

	/* Direct buf_mldsa44_ed25519_verify negative & dual-verify tests */
	{
		unsigned int hdr = 4U + 4U + COMPSIG_SIG_NAME_44_ED25519_LEN;
		unsigned int rawsig_off = hdr + 4U;

		ASSERT_EQ(buf_mldsa44_ed25519_verify(NULL, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		buf_setpos(sigwire, hdr);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(sigwire, NULL, msg), DROPBEAR_FAILURE);
		buf_setpos(sigwire, hdr);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(sigwire, key->mldsa44_ed25519_key, NULL),
			DROPBEAR_FAILURE);
		sigwire->pos = sigwire->len + 1U;
		ASSERT_EQ(buf_mldsa44_ed25519_verify(sigwire, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);

		/* < 4 bytes */
		buf_setlen(mut, 3); buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);

		/* sig_len - 1, sig_len + 1, truncated sig */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, sigwire->data + hdr, sigwire->len - hdr);
		mut->data[3] -= 1U;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);

		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, sigwire->data + hdr, sigwire->len - hdr);
		mut->data[3] += 1U;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);

		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, sigwire->data + hdr, sigwire->len - hdr - 1U);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);

		/* Dual-verify: corrupt ONLY ML-DSA sig (first & last byte) */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, sigwire->data + hdr, sigwire->len - hdr);
		mut->data[4] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		ASSERT_EQ(mut->pos, 4);
		mut->data[4] ^= 0x01;
		mut->data[4U + MLDSA44_SIG_LEN - 1U] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4U + MLDSA44_SIG_LEN - 1U] ^= 0x01;

		/* Dual-verify: corrupt ONLY Ed25519 sig (first & last byte) */
		mut->data[4U + MLDSA44_SIG_LEN] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4U + MLDSA44_SIG_LEN] ^= 0x01;
		mut->data[4U + MLDSA44_ED25519_RAW_SIG_LEN - 1U] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4U + MLDSA44_ED25519_RAW_SIG_LEN - 1U] ^= 0x01;

		/* Valid verify advances pos cleanly */
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_SUCCESS);
		ASSERT_EQ(mut->pos, mut->len);

		/* Flip msg byte */
		msg->data[0] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa44_ed25519_verify(mut, key->mldsa44_ed25519_key, msg),
			DROPBEAR_FAILURE);
		msg->data[0] ^= 0x01;
		(void)rawsig_off;
	}

	test_buf_verify_outer_framing(pubonly, sigwire, DROPBEAR_SIGNATURE_MLDSA44_ED25519, msg);

	/* Direct signkey_ossh outer vs inner pubkey checks */
	{
		buffer *ossh_inner = buf_new(MAX_PRIVKEY_SIZE);
		sign_key *akey = new_sign_key();

		buf_put_mldsa44_ed25519_priv_ossh(ossh_inner, key);

		/* outer == NULL -> success */
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_SUCCESS);

		/* outer != NULL matching -> success */
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_SUCCESS);

		/* outer mldsa_pk mismatch (first & last byte) -> failure */
		akey->mldsa44_ed25519_key->mldsa_pk[0] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa44_ed25519_key->mldsa_pk[0] ^= 0x01;

		akey->mldsa44_ed25519_key->mldsa_pk[MLDSA44_PK_LEN - 1U] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa44_ed25519_key->mldsa_pk[MLDSA44_PK_LEN - 1U] ^= 0x01;

		/* outer ed25519.pub mismatch (first & last byte) -> failure */
		akey->mldsa44_ed25519_key->ed25519.pub[0] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa44_ed25519_key->ed25519.pub[0] ^= 0x01;

		akey->mldsa44_ed25519_key->ed25519.pub[ED25519_KEY_LEN - 1U] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa44_ed25519_key->ed25519.pub[ED25519_KEY_LEN - 1U] ^= 0x01;

		/* malformed inner buffer -> failure */
		ossh_inner->data[ossh_inner->len - 1U] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa44_ed25519_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);

		sign_key_free(akey);
		buf_burn_free(ossh_inner);
	}

	sign_key_free(pubonly);
	sign_key_free(key);
	buf_free(msg);
	buf_free(pubwire);
	buf_burn_free(privwire);
	buf_free(sigwire);
	buf_burn_free(mut);
}
#endif /* DROPBEAR_MLDSA44_ED25519 */

#if DROPBEAR_MLDSA87_P384
static void build_mldsa87_pub_wire(buffer *dst, const char *alg, unsigned int alglen,
	unsigned int rawlen, const unsigned char *mldsa_pk,
	unsigned int qlen, const unsigned char *qbytes, unsigned int qbytes_actual) {
	buf_setlen(dst, 0);
	buf_setpos(dst, 0);
	buf_putstring(dst, alg, alglen);
	buf_putint(dst, rawlen);
	buf_putbytes(dst, mldsa_pk, MLDSA87_PK_LEN);
	buf_putint(dst, qlen);
	buf_putbytes(dst, qbytes, qbytes_actual);
	buf_setpos(dst, 0);
}

static void test_mldsa87_p384_full(void) {
	unsigned int namelen = 0;
	const char *name = NULL;
	sign_key *key = NULL;
	sign_key *pubonly = NULL;
	buffer *msg = buf_new(16);
	buffer *pubwire = buf_new(SSH_STRING_LEN(MAX_PUBKEY_SIZE));
	buffer *privwire = buf_new(MAX_PRIVKEY_SIZE);
	buffer *sigwire = buf_new(SSH_STRING_LEN(MAX_SIG_SIZE) + 64U);
	buffer *mut = buf_new(SSH_STRING_LEN(MAX_SIG_SIZE) + 128U);
	dropbear_mldsa87_p384_key tmpk;
	unsigned char qraw[COMPSIG_P384_POINT_LEN];
	char db_path[512], ossh_path[512];
	sign_key *loaded_db = NULL, *loaded_ossh = NULL;
	enum signkey_type kt;

	tests_run++;
	buf_putbytes(msg, (const unsigned char *)"composite-87-msg", 16);

	/* signkey type/name mappings */
	name = signkey_name_from_type(DROPBEAR_SIGNKEY_MLDSA87_P384, &namelen);
	ASSERT_EQ(namelen, COMPSIG_SIG_NAME_87_P384_LEN);
	ASSERT_EQ(strcmp(name, COMPSIG_SIG_NAME_87_P384), 0);
	ASSERT_EQ(signkey_type_from_name(COMPSIG_SIG_NAME_87_P384,
		COMPSIG_SIG_NAME_87_P384_LEN), DROPBEAR_SIGNKEY_MLDSA87_P384);
	name = signature_name_from_type(DROPBEAR_SIGNATURE_MLDSA87_P384, &namelen);
	ASSERT_EQ(strcmp(name, COMPSIG_SIG_NAME_87_P384), 0);
	ASSERT_EQ(signature_type_from_name(COMPSIG_SIG_NAME_87_P384,
		COMPSIG_SIG_NAME_87_P384_LEN), DROPBEAR_SIGNATURE_MLDSA87_P384);
	ASSERT_EQ(signkey_type_from_signature(DROPBEAR_SIGNATURE_MLDSA87_P384),
		DROPBEAR_SIGNKEY_MLDSA87_P384);
	ASSERT_EQ(signature_type_from_signkey(DROPBEAR_SIGNKEY_MLDSA87_P384),
		DROPBEAR_SIGNATURE_MLDSA87_P384);
	ASSERT_EQ(signkey_generate_get_bits(DROPBEAR_SIGNKEY_MLDSA87_P384, 0), 0);

	/* gensignkey + import_read/write Dropbear + OpenSSH */
	make_tmp_path(db_path, sizeof(db_path), "gen87_db");
	make_tmp_path(ossh_path, sizeof(ossh_path), "gen87_ossh");
	unlink(db_path);
	unlink(ossh_path);

	ASSERT_EQ(signkey_generate(DROPBEAR_SIGNKEY_MLDSA87_P384, 0, db_path, 0),
		DROPBEAR_SUCCESS);
	loaded_db = import_read(db_path, NULL, KEYFILE_DROPBEAR);
	ASSERT_TRUE(loaded_db != NULL && loaded_db->type == DROPBEAR_SIGNKEY_MLDSA87_P384);
	ASSERT_TRUE(signkey_key_ptr(loaded_db, DROPBEAR_SIGNKEY_MLDSA87_P384)
		== (void **)&loaded_db->mldsa87_p384_key);

	ASSERT_EQ(import_write(ossh_path, loaded_db, NULL, KEYFILE_OPENSSH), 1);
	loaded_ossh = import_read(ossh_path, NULL, KEYFILE_OPENSSH);
	ASSERT_TRUE(loaded_ossh != NULL && loaded_ossh->type == DROPBEAR_SIGNKEY_MLDSA87_P384);
	ASSERT_EQ(memcmp(loaded_db->mldsa87_p384_key->mldsa_pk,
		loaded_ossh->mldsa87_p384_key->mldsa_pk, MLDSA87_PK_LEN), 0);

	unlink(db_path);
	unlink(ossh_path);
	sign_key_free(loaded_ossh);
	key = loaded_db;

	buf_put_pub_key(pubwire, key, DROPBEAR_SIGNKEY_MLDSA87_P384);
	buf_put_priv_key(privwire, key, DROPBEAR_SIGNKEY_MLDSA87_P384);
	memcpy(qraw, pubwire->data + 4U + 4U + COMPSIG_SIG_NAME_87_P384_LEN + 4U
		+ MLDSA87_PK_LEN + 4U, COMPSIG_P384_POINT_LEN);

	pubonly = new_sign_key();
	buf_setpos(pubwire, 4);
	kt = DROPBEAR_SIGNKEY_ANY;
	ASSERT_EQ(buf_get_pub_key(pubwire, pubonly, &kt), DROPBEAR_SUCCESS);
	ASSERT_EQ(kt, DROPBEAR_SIGNKEY_MLDSA87_P384);
	ASSERT_EQ(pubonly->mldsa87_p384_key->has_priv, 0);

	/* Find a valid signature hitting exact MLDSA87_P384_RAW_SIG_MAX_LEN (4733) */
	{
		int attempt, hit_max = 0;
		for (attempt = 0; attempt < 96; attempt++) {
			unsigned int raw_sig_len;
			buf_setlen(sigwire, 0);
			buf_setpos(sigwire, 0);
			buf_put_sign(sigwire, key, DROPBEAR_SIGNATURE_MLDSA87_P384, msg);
			buf_setpos(sigwire, 4U + 4U + COMPSIG_SIG_NAME_87_P384_LEN);
			raw_sig_len = buf_getint(sigwire);
			buf_setpos(sigwire, 0);
			ASSERT_EQ(buf_verify(sigwire, pubonly, DROPBEAR_SIGNATURE_MLDSA87_P384, msg),
				DROPBEAR_SUCCESS);
			if (raw_sig_len == MLDSA87_P384_RAW_SIG_MAX_LEN) {
				hit_max = 1;
				break;
			}
		}
		ASSERT_TRUE(hit_max);
	}

	mldsa87_p384_key_free(NULL);

	/* Negative/boundary tests on buf_get_mldsa87_p384_pub_key */
	memset(&tmpk, 0xAA, sizeof(tmpk));
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(NULL, &tmpk), DROPBEAR_FAILURE);
	buf_setpos(privwire, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(privwire, NULL), DROPBEAR_FAILURE);

	buf_setlen(mut, 4); mut->pos = 5;
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	buf_setlen(mut, 3); buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	memset(&tmpk, 0xAA, sizeof(tmpk));
	build_mldsa87_pub_wire(mut, "ssh-mldsa87-p383", 16, MLDSA87_P384_RAW_PUB_LEN,
		key->mldsa87_p384_key->mldsa_pk, COMPSIG_P384_POINT_LEN, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);
	ASSERT_EQ(tmpk.has_priv, 0);

	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN - 1U, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN + 1U, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putstring(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN);
	buf_putbytes(mut, (const unsigned char *)"abc", 3);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Wrong qlen (96, 98), truncated q, compressed point, off-curve */
	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN - 1U, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);

	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN + 1U, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	qraw[0] = 0x02;
	memset(&tmpk, 0xAA, sizeof(tmpk));
	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);

	memset(qraw, 0, sizeof(qraw));
	qraw[0] = 0x04;
	build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
		MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
		COMPSIG_P384_POINT_LEN, qraw, COMPSIG_P384_POINT_LEN);
	ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_TRUE(tmpk.ecdsa_key == NULL);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);

	/* Composite P-384 SEC1 point edge cases: (0, sqrt(b)) accepted; x == p / y == p rejected */
	{
		unsigned char qzero[COMPSIG_P384_POINT_LEN];
		unsigned char qbad[COMPSIG_P384_POINT_LEN];
		mp_int *mp_p = NULL, *mp_b = NULL, *mp_exp = NULL, *mp_y = NULL, *mp_gx = NULL;
		size_t written = 0;

		m_mp_alloc_init_multi(&mp_p, &mp_b, &mp_exp, &mp_y, &mp_gx, NULL);
		ASSERT_EQ(mp_read_radix(mp_p, (char *)ecc_curve_nistp384.dp->prime, 16), CRYPT_OK);
		ASSERT_EQ(mp_read_radix(mp_b, (char *)ecc_curve_nistp384.dp->B, 16), CRYPT_OK);
		ASSERT_EQ(mp_read_radix(mp_gx, (char *)ecc_curve_nistp384.dp->Gx, 16), CRYPT_OK);
		ASSERT_EQ(mp_add_d(mp_p, 1, mp_exp), CRYPT_OK);
		ASSERT_EQ(mp_div_2d(mp_exp, 2, mp_exp, NULL), CRYPT_OK);
		ASSERT_EQ(mp_exptmod(mp_b, mp_exp, mp_p, mp_y), CRYPT_OK);

		memset(qzero, 0, sizeof(qzero));
		qzero[0] = 0x04;
		ASSERT_EQ(mp_to_ubin(mp_y, qzero + 1 + 48 + (48 - mp_ubin_size(mp_y)),
			(size_t)mp_ubin_size(mp_y), &written), CRYPT_OK);
		memset(&tmpk, 0, sizeof(tmpk));
		build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
			MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
			COMPSIG_P384_POINT_LEN, qzero, COMPSIG_P384_POINT_LEN);
		ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_SUCCESS);
		ecc_free(tmpk.ecdsa_key); m_free(tmpk.ecdsa_key);

		/* Non-canonical x == p */
		memset(qbad, 0, sizeof(qbad));
		qbad[0] = 0x04;
		ASSERT_EQ(mp_to_ubin(mp_p, qbad + 1 + (48 - mp_ubin_size(mp_p)),
			(size_t)mp_ubin_size(mp_p), &written), CRYPT_OK);
		ASSERT_EQ(mp_to_ubin(mp_y, qbad + 1 + 48 + (48 - mp_ubin_size(mp_y)),
			(size_t)mp_ubin_size(mp_y), &written), CRYPT_OK);
		memset(&tmpk, 0xAA, sizeof(tmpk));
		build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
			MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
			COMPSIG_P384_POINT_LEN, qbad, COMPSIG_P384_POINT_LEN);
		ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
		ASSERT_TRUE(tmpk.ecdsa_key == NULL);
		ASSERT_EQ(tmpk.mldsa_pk[0], 0);

		/* Non-canonical y == p */
		memset(qbad, 0, sizeof(qbad));
		qbad[0] = 0x04;
		ASSERT_EQ(mp_to_ubin(mp_gx, qbad + 1 + (48 - mp_ubin_size(mp_gx)),
			(size_t)mp_ubin_size(mp_gx), &written), CRYPT_OK);
		ASSERT_EQ(mp_to_ubin(mp_p, qbad + 1 + 48 + (48 - mp_ubin_size(mp_p)),
			(size_t)mp_ubin_size(mp_p), &written), CRYPT_OK);
		memset(&tmpk, 0xAA, sizeof(tmpk));
		build_mldsa87_pub_wire(mut, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
			MLDSA87_P384_RAW_PUB_LEN, key->mldsa87_p384_key->mldsa_pk,
			COMPSIG_P384_POINT_LEN, qbad, COMPSIG_P384_POINT_LEN);
		ASSERT_EQ(buf_get_mldsa87_p384_pub_key(mut, &tmpk), DROPBEAR_FAILURE);
		ASSERT_TRUE(tmpk.ecdsa_key == NULL);
		ASSERT_EQ(tmpk.mldsa_pk[0], 0);

		m_mp_free_multi(&mp_p, &mp_b, &mp_exp, &mp_y, &mp_gx, NULL);
	}

	/* priv_key boundary / negative tests */
	/* Bad pubkey prefix in priv_key */
	buf_setlen(mut, 3); buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Missing privlen */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4U, pubwire->len - 4U);
	buf_setpos(mut, 0);
	memset(&tmpk, 0xAA, sizeof(tmpk));
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_TRUE(tmpk.ecdsa_key == NULL);
	ASSERT_EQ(tmpk.mldsa_pk[0], 0);
	ASSERT_EQ(tmpk.has_priv, 0);

	/* privlen == MLDSA_SEED_LEN + 3U (35 -> fail) */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4U, pubwire->len - 4U);
	buf_putint(mut, MLDSA_SEED_LEN + 3U);
	buf_putbytes(mut, key->mldsa87_p384_key->mldsa_seed, MLDSA_SEED_LEN);
	buf_putbytes(mut, (const unsigned char *)"abc", 3);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_TRUE(tmpk.ecdsa_key == NULL);

	/* privlen == MLDSA_SEED_LEN + 4U (36 -> d=0 mpint -> validate_priv_key fails) */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4U, pubwire->len - 4U);
	buf_putint(mut, MLDSA_SEED_LEN + 4U);
	buf_putbytes(mut, key->mldsa87_p384_key->mldsa_seed, MLDSA_SEED_LEN);
	buf_putint(mut, 0);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
	ASSERT_TRUE(tmpk.ecdsa_key == NULL);

	/* privlen == MLDSA87_P384_RAW_PRIV_MAX_LEN + 1U (86 -> fail) */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, pubwire->data + 4U, pubwire->len - 4U);
	buf_putint(mut, MLDSA87_P384_RAW_PRIV_MAX_LEN + 1U);
	buf_putbytes(mut, privwire->data + (pubwire->len - 4U) + 4U,
		privwire->len - (pubwire->len - 4U) - 4U);
	buf_putbytes(mut, (const unsigned char *)"0123456789abcdef", 16);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Exact max privlen == 85 (order - 1 has 49-byte mpint) -> MUST SUCCEED! */
	{
		unsigned char pk87_t[MLDSA87_PK_LEN], sk87_t[MLDSA87_SK_LEN];
		unsigned char seed87_t[MLDSA_SEED_LEN];
		ecc_key *ordm1 = m_malloc(sizeof(*ordm1));
		void *order = NULL, *prime = NULL, *mp_one = NULL;
		buffer *maxpriv = buf_new(MAX_PRIVKEY_SIZE);

		memset(seed87_t, 0x33, sizeof(seed87_t));
		dropbear_mldsa87_keypair_from_seed(seed87_t, pk87_t, sk87_t);
		ASSERT_EQ(ecc_make_key_ex(NULL, dropbear_ltc_prng, ordm1,
			ecc_curve_nistp384.dp), CRYPT_OK);
		ASSERT_EQ(ltc_init_multi(&order, &prime, &mp_one, NULL), CRYPT_OK);
		ASSERT_EQ(ltc_mp.set_int(mp_one, 1), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(order, (char *)ordm1->dp->order, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(prime, (char *)ordm1->dp->prime, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.sub(order, mp_one, ordm1->k), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(ordm1->pubkey.x, (char *)ordm1->dp->Gx, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(ordm1->pubkey.y, (char *)ordm1->dp->Gy, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.sub(prime, ordm1->pubkey.y, ordm1->pubkey.y), CRYPT_OK);
		ASSERT_EQ(ltc_mp.set_int(ordm1->pubkey.z, 1), CRYPT_OK);

		memset(&tmpk, 0, sizeof(tmpk));
		memcpy(tmpk.mldsa_seed, seed87_t, MLDSA_SEED_LEN);
		memcpy(tmpk.mldsa_pk, pk87_t, MLDSA87_PK_LEN);
		memcpy(tmpk.mldsa_sk, sk87_t, MLDSA87_SK_LEN);
		tmpk.ecdsa_key = ordm1;
		tmpk.has_priv = 1;
		buf_put_mldsa87_p384_priv_key(maxpriv, &tmpk);
		buf_setpos(maxpriv, 0);
		ecc_free(ordm1); m_free(ordm1);
		ltc_deinit_multi(order, prime, mp_one, NULL);

		memset(&tmpk, 0xAA, sizeof(tmpk));
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(maxpriv, &tmpk), DROPBEAR_SUCCESS);
		ASSERT_EQ(maxpriv->pos, maxpriv->len);
		ecc_free(tmpk.ecdsa_key);
		m_free(tmpk.ecdsa_key);
		buf_burn_free(maxpriv);
	}

	/* Unconditional trailing byte inside privview using RFC 10073 sk (privlen=84 < 85) -> fail */
	{
		buffer *rfc_sk = decode_b64_buf(B64_RFC87_SSH_SK);
		unsigned int hdr_end = 4U + COMPSIG_SIG_NAME_87_P384_LEN + 4U + MLDSA87_P384_RAW_PUB_LEN;
		unsigned int rfc_privlen = rfc_sk->len - hdr_end - 4U;
		ASSERT_TRUE(rfc_privlen < MLDSA87_P384_RAW_PRIV_MAX_LEN);
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, rfc_sk->data, hdr_end);
		buf_putint(mut, rfc_privlen + 1U);
		buf_putbytes(mut, rfc_sk->data + hdr_end + 4U, rfc_privlen);
		buf_putbyte(mut, 0x77);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
		buf_burn_free(rfc_sk);
	}

	/* P-384 scalar edge cases with Q = G (d = 1 valid vs n+1, n-1, non-minimal 0x00, truncated mpint) */
	{
		unsigned char pk87_t[MLDSA87_PK_LEN], sk87_t[MLDSA87_SK_LEN];
		unsigned char seed87_t[MLDSA_SEED_LEN];
		unsigned char q_g[COMPSIG_P384_POINT_LEN];
		void *gx = NULL, *gy = NULL, *order = NULL, *mp_one = NULL, *mp_bad = NULL;
		buffer *gpub = buf_new(MAX_PUBKEY_SIZE);
		size_t written = 0;

		memset(seed87_t, 0x44, sizeof(seed87_t));
		dropbear_mldsa87_keypair_from_seed(seed87_t, pk87_t, sk87_t);
		ASSERT_EQ(ltc_init_multi(&gx, &gy, &order, &mp_one, &mp_bad, NULL), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(gx, (char *)ecc_curve_nistp384.dp->Gx, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(gy, (char *)ecc_curve_nistp384.dp->Gy, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.read_radix(order, (char *)ecc_curve_nistp384.dp->order, 16), CRYPT_OK);
		ASSERT_EQ(ltc_mp.set_int(mp_one, 1), CRYPT_OK);
		memset(q_g, 0, sizeof(q_g));
		q_g[0] = 0x04;
		ASSERT_EQ(mp_to_ubin((mp_int *)gx, q_g + 1, 48, &written), CRYPT_OK);
		ASSERT_EQ(mp_to_ubin((mp_int *)gy, q_g + 1 + 48, 48, &written), CRYPT_OK);
		build_mldsa87_pub_wire(gpub, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN,
			MLDSA87_P384_RAW_PUB_LEN, pk87_t, COMPSIG_P384_POINT_LEN, q_g, COMPSIG_P384_POINT_LEN);

		/* d = 1 with Q = G -> valid */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, gpub->data, gpub->len);
		buf_putint(mut, MLDSA_SEED_LEN + 4U + 1U);
		buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
		buf_putint(mut, 1U);
		buf_putbyte(mut, 0x01);
		buf_setpos(mut, 0);
		memset(&tmpk, 0, sizeof(tmpk));
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_SUCCESS);
		ecc_free(tmpk.ecdsa_key); m_free(tmpk.ecdsa_key);
		tmpk.ecdsa_key = NULL;

		/* d = n + 1 (matches Q = G mod n, out of [1, n-1]) -> fail */
		{
			buffer *dbuf = buf_new(64);
			ASSERT_EQ(ltc_mp.add(order, mp_one, mp_bad), CRYPT_OK);
			buf_putmpint(dbuf, (mp_int *)mp_bad);
			buf_setlen(mut, 0); buf_setpos(mut, 0);
			buf_putbytes(mut, gpub->data, gpub->len);
			buf_putint(mut, MLDSA_SEED_LEN + dbuf->len);
			buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
			buf_putbytes(mut, dbuf->data, dbuf->len);
			buf_setpos(mut, 0);
			ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

			/* d = n - 1 (valid scalar range, maps to -G != G) -> fail */
			ASSERT_EQ(ltc_mp.sub(order, mp_one, mp_bad), CRYPT_OK);
			buf_setlen(dbuf, 0); buf_setpos(dbuf, 0);
			buf_putmpint(dbuf, (mp_int *)mp_bad);
			buf_setlen(mut, 0); buf_setpos(mut, 0);
			buf_putbytes(mut, gpub->data, gpub->len);
			buf_putint(mut, MLDSA_SEED_LEN + dbuf->len);
			buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
			buf_putbytes(mut, dbuf->data, dbuf->len);
			buf_setpos(mut, 0);
			ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);
			buf_burn_free(dbuf);
		}

		/* Non-minimal leading zero for d = 1 (0x00, 0x01) -> fail */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, gpub->data, gpub->len);
		buf_putint(mut, MLDSA_SEED_LEN + 4U + 2U);
		buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
		buf_putint(mut, 2U);
		buf_putbyte(mut, 0x00); buf_putbyte(mut, 0x01);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

		/* Truncated mpint in privview (privlen = 36, claims 1-byte mpint with 0 data bytes) -> fail */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, gpub->data, gpub->len);
		buf_putint(mut, MLDSA_SEED_LEN + 4U);
		buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
		buf_putint(mut, 1U);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

		/* Canonical zero scalar d = 0 (mpint len == 0) -> fail in dropbear_ecc_validate_priv_key */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, gpub->data, gpub->len);
		buf_putint(mut, MLDSA_SEED_LEN + 4U);
		buf_putbytes(mut, seed87_t, MLDSA_SEED_LEN);
		buf_putint(mut, 0U);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

		ltc_deinit_multi(gx, gy, order, mp_one, mp_bad, NULL);
		buf_free(gpub);
	}

	/* Truncated privwire, flipped mldsa_seed, wrong P-384 scalar */
	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len - 1U);
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[pubwire->len] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[4U + COMPSIG_SIG_NAME_87_P384_LEN + 4U + MLDSA87_PK_LEN - 1U] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	buf_setlen(mut, 0); buf_setpos(mut, 0);
	buf_putbytes(mut, privwire->data, privwire->len);
	mut->data[privwire->len - 1U] ^= 0x01;
	buf_setpos(mut, 0);
	ASSERT_EQ(buf_get_mldsa87_p384_priv_key(mut, &tmpk), DROPBEAR_FAILURE);

	/* Direct buf_mldsa87_p384_verify negative & dual-verify tests */
	{
		unsigned int hdr = 4U + 4U + COMPSIG_SIG_NAME_87_P384_LEN;
		dropbear_mldsa87_p384_key badk;
		unsigned int rlen;

		/* Obtain a signature with sig_len < MLDSA87_P384_RAW_SIG_MAX_LEN so we can test trailing byte */
		for (;;) {
			buf_setlen(sigwire, 0); buf_setpos(sigwire, 0);
			buf_put_sign(sigwire, key, DROPBEAR_SIGNATURE_MLDSA87_P384, msg);
			if (sigwire->len - hdr - 4U < MLDSA87_P384_RAW_SIG_MAX_LEN) {
				break;
			}
		}

		ASSERT_EQ(buf_mldsa87_p384_verify(NULL, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		buf_setpos(sigwire, hdr);
		ASSERT_EQ(buf_mldsa87_p384_verify(sigwire, NULL, msg), DROPBEAR_FAILURE);
		memset(&badk, 0, sizeof(badk));
		buf_setpos(sigwire, hdr);
		ASSERT_EQ(buf_mldsa87_p384_verify(sigwire, &badk, msg), DROPBEAR_FAILURE);
		buf_setpos(sigwire, hdr);
		ASSERT_EQ(buf_mldsa87_p384_verify(sigwire, key->mldsa87_p384_key, NULL),
			DROPBEAR_FAILURE);
		sigwire->pos = sigwire->len + 1U;
		ASSERT_EQ(buf_mldsa87_p384_verify(sigwire, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);

		buf_setlen(mut, 3); buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);

		/* sig_len < MLDSA87_SIG_LEN */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putint(mut, MLDSA87_SIG_LEN - 1U);
		buf_putbytes(mut, sigwire->data + hdr + 4U, MLDSA87_SIG_LEN - 1U);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);

		/* sig_len > MLDSA87_P384_RAW_SIG_MAX_LEN */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putint(mut, MLDSA87_P384_RAW_SIG_MAX_LEN + 1U);
		buf_putbytes(mut, sigwire->data + hdr + 4U, sigwire->len - hdr - 4U);
		buf_putbytes(mut, msg->data, 16);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);

		/* Trailing byte inside sigview */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putint(mut, (sigwire->len - hdr - 4U) + 1U);
		buf_putbytes(mut, sigwire->data + hdr + 4U, sigwire->len - hdr - 4U);
		buf_putbyte(mut, 0x99);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);

		/* Corrupt ONLY ML-DSA-87 sig (first and last byte) */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putbytes(mut, sigwire->data + hdr, sigwire->len - hdr);
		mut->data[4] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4] ^= 0x01;
		mut->data[4U + MLDSA87_SIG_LEN - 1U] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4U + MLDSA87_SIG_LEN - 1U] ^= 0x01;

		/* Corrupt ONLY ECDSA r (inside mpint r) */
		buf_setpos(mut, 4U + MLDSA87_SIG_LEN);
		rlen = buf_getint(mut);
		mut->data[mut->pos + rlen - 1U] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		mut->data[4U + MLDSA87_SIG_LEN + 4U + rlen - 1U] ^= 0x01;

		/* Corrupt ONLY ECDSA s */
		mut->data[mut->len - 1U] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		mut->data[mut->len - 1U] ^= 0x01;

		/* Flip msg */
		msg->data[0] ^= 0x01;
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
		msg->data[0] ^= 0x01;

		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_SUCCESS);
		ASSERT_EQ(mut->pos, mut->len);

		/* Truncated < 4B ECDSA mpint inside composite sig returns DROPBEAR_FAILURE without exit */
		buf_setlen(mut, 0); buf_setpos(mut, 0);
		buf_putint(mut, MLDSA87_SIG_LEN + 2U);
		buf_putbytes(mut, sigwire->data + hdr + 4U, MLDSA87_SIG_LEN + 2U);
		buf_setpos(mut, 0);
		ASSERT_EQ(buf_mldsa87_p384_verify(mut, key->mldsa87_p384_key, msg),
			DROPBEAR_FAILURE);
	}

	test_buf_verify_outer_framing(pubonly, sigwire, DROPBEAR_SIGNATURE_MLDSA87_P384, msg);

	/* Direct signkey_ossh outer vs inner pubkey checks for mldsa87-p384 */
	{
		buffer *ossh_inner = buf_new(MAX_PRIVKEY_SIZE);
		sign_key *akey = new_sign_key();
		const ltc_ecc_set_type *saved_dp;
		ltc_ecc_set_type fake_dp;
		void *mp_one = NULL;

		ASSERT_EQ(ltc_mp.init(&mp_one), CRYPT_OK);
		ASSERT_EQ(ltc_mp.set_int(mp_one, 1), CRYPT_OK);
		buf_put_mldsa87_p384_priv_ossh(ossh_inner, key);

		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_SUCCESS);

		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_SUCCESS);

		akey->mldsa87_p384_key->mldsa_pk[0] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa87_p384_key->mldsa_pk[0] ^= 0x01;

		akey->mldsa87_p384_key->mldsa_pk[MLDSA87_PK_LEN - 1U] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa87_p384_key->mldsa_pk[MLDSA87_PK_LEN - 1U] ^= 0x01;

		saved_dp = akey->mldsa87_p384_key->ecdsa_key->dp;
		memset(&fake_dp, 0, sizeof(fake_dp));
		akey->mldsa87_p384_key->ecdsa_key->dp = &fake_dp;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		akey->mldsa87_p384_key->ecdsa_key->dp = saved_dp;

		ASSERT_EQ(ltc_mp.add(akey->mldsa87_p384_key->ecdsa_key->pubkey.x, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.x), CRYPT_OK);
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(akey->mldsa87_p384_key->ecdsa_key->pubkey.x, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.x), CRYPT_OK);

		ASSERT_EQ(ltc_mp.add(akey->mldsa87_p384_key->ecdsa_key->pubkey.y, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.y), CRYPT_OK);
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(akey->mldsa87_p384_key->ecdsa_key->pubkey.y, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.y), CRYPT_OK);

		ASSERT_EQ(ltc_mp.add(akey->mldsa87_p384_key->ecdsa_key->pubkey.z, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.z), CRYPT_OK);
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);
		ASSERT_EQ(ltc_mp.sub(akey->mldsa87_p384_key->ecdsa_key->pubkey.z, mp_one,
			akey->mldsa87_p384_key->ecdsa_key->pubkey.z), CRYPT_OK);

		ossh_inner->data[ossh_inner->len - 1U] ^= 0x01;
		buf_setpos(ossh_inner, 0);
		ASSERT_EQ(buf_get_mldsa87_p384_priv_ossh(ossh_inner, akey), DROPBEAR_FAILURE);

		ltc_mp.deinit(mp_one);
		sign_key_free(akey);
		buf_burn_free(ossh_inner);
	}

	sign_key_free(pubonly);
	sign_key_free(key);
	buf_free(msg);
	buf_free(pubwire);
	buf_burn_free(privwire);
	buf_free(sigwire);
	buf_burn_free(mut);
}
#endif /* DROPBEAR_MLDSA87_P384 */

int main(void) {
	crypto_init();
	seedrandom();

	test_bounds_and_algolist();
	test_libcrux_glue();
#if DROPBEAR_COMPSIG_DEP
	test_composite_m_prime();
#endif
	test_crypto_helpers();
	test_kats_and_draft01();
#if DROPBEAR_MLDSA44_ED25519
	test_mldsa44_ed25519_full();
#endif
#if DROPBEAR_MLDSA87_P384
	test_mldsa87_p384_full();
#endif

	printf("test_mldsa_unit: %d test groups PASSED (mldsa44_ed25519=%d, mldsa87_p384=%d)\n",
		tests_run, DROPBEAR_MLDSA44_ED25519, DROPBEAR_MLDSA87_P384);
	return 0;
}
