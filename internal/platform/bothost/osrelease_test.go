package bothost

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOSReleaseValue(t *testing.T) {
	cases := []struct {
		name  string
		data  string
		want  string
		found bool
	}{
		{"double quoted", `IMAGE_ID="hatch-image"`, "hatch-image", true},
		{"single quoted", `IMAGE_ID='hatch-image'`, "hatch-image", true},
		{"unquoted", `IMAGE_ID=hatch-image`, "hatch-image", true},
		{"escaped quote in double quotes", `IMAGE_ID="a\"b"`, `a"b`, true},
		{"escaped dollar backslash backtick", "IMAGE_ID=\"\\$x\\\\y\\`z\"", "$x\\y`z", true},
		{"other backslash kept in double quotes", `IMAGE_ID="a\nb"`, `a\nb`, true},
		{"backslash in single quotes kept", `IMAGE_ID='a\"b'`, `a\"b`, true},
		{"unquoted escape", `IMAGE_ID=hatch\-image`, "hatch-image", true},
		{"joined quotes", `IMAGE_ID="hatch"'-image'`, "hatch-image", true},
		{"surrounding spaces", "   IMAGE_ID=\"hatch-image\"   ", "hatch-image", true},
		{"crlf", "IMAGE_ID=\"hatch-image\"\r\n", "hatch-image", true},
		{"comment ignored", "#IMAGE_ID=\"hatch-image\"\n", "", false},
		{"indented comment ignored", "  # IMAGE_ID=hatch-image\n", "", false},
		{"blank lines", "\n\nID=ubuntu\n\nIMAGE_ID=hatch-image\n\n", "hatch-image", true},
		{"last wins", "IMAGE_ID=one\nIMAGE_ID=two\n", "two", true},
		{"last unparseable wins as none", "IMAGE_ID=one\nIMAGE_ID=\"two\n", "", false},
		{"key prefix not a match", "IMAGE_ID_X=hatch-image\n", "", false},
		{"key suffix not a match", "XIMAGE_ID=hatch-image\n", "", false},
		{"space before equals", "IMAGE_ID =hatch-image\n", "", false},
		{"open double quote", `IMAGE_ID="hatch-image`, "", false},
		{"open single quote", `IMAGE_ID='hatch-image`, "", false},
		{"trailing backslash", `IMAGE_ID=hatch\`, "", false},
		{"unquoted space", `IMAGE_ID=hatch image`, "", false},
		{"unquoted dollar", `IMAGE_ID=$X`, "", false},
		{"dollar in double quotes", `IMAGE_ID="$X"`, "", false},
		{"backtick in double quotes", "IMAGE_ID=\"`x`\"", "", false},
		{"unquoted semicolon", `IMAGE_ID=a;b`, "", false},
		{"empty", `IMAGE_ID=`, "", true},
		{"missing", "ID=ubuntu\n", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, found := osReleaseValue([]byte(tc.data), "IMAGE_ID")
			require.Equal(t, tc.found, found)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestImageIDPrefixDoesNotMatch(t *testing.T) {
	for _, data := range []string{
		"IMAGE_ID=hatch-image-2\n",
		"IMAGE_ID=\"hatch-imagex\"\n",
		"IMAGE_ID=hatch\n",
		"IMAGE_ID=\"hatch-image \"\n",
		"IMAGE_ID=HATCH-IMAGE\n",
	} {
		f := museFacts()
		f.files["/etc/os-release"] = []byte(data)
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok, data)
	}
}
