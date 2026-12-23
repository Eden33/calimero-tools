/*
    Calimero 2 - A library for KNX network access
    Copyright (c) 2019, 2025 B. Malinowsky

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

    Linking this library statically or dynamically with other modules is
    making a combined work based on this library. Thus, the terms and
    conditions of the GNU General Public License cover the whole
    combination.

    As a special exception, the copyright holders of this library give you
    permission to link this library with independent modules to produce an
    executable, regardless of the license terms of these independent
    modules, and to copy and distribute the resulting executable under terms
    of your choice, provided that you also meet, for each linked independent
    module, the terms and conditions of the license of that module. An
    independent module is a module which is not derived from or based on
    this library. If you modify this library, you may extend this exception
    to your version of the library, but you are not obligated to do so. If
    you do not wish to do so, delete this exception statement from your
    version.
*/

package tuwien.auto.calimero.tools;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.enums.EncryptionMethod;
import tuwien.auto.calimero.GroupAddress;
import tuwien.auto.calimero.GroupAddress.Presentation;
import tuwien.auto.calimero.KNXFormatException;
import tuwien.auto.calimero.datapoint.DatapointMap;
import tuwien.auto.calimero.datapoint.StateDP;
import tuwien.auto.calimero.secure.KnxSecureException;
import tuwien.auto.calimero.xml.KNXMLException;

/**
 * Represents a KNX project resource.
 */
public final class KnxProject {
	private static final String knxproj = ".knxproj";

	private final Path project;
	private final String name;
	private volatile Document document; // assigned once with non-null
	private volatile Presentation style; // from project.xml, null if missing or not a known style

	public static List<Path> list(final Path dir) throws IOException {
		try (var list = Files.list(dir)) {
			return list.filter(path -> path.toString().endsWith(knxproj)).collect(Collectors.toList());
		}
	}

	public static KnxProject from(final Path project) {
		try {
			Path root = project;
			// extract zipped project
			if (project.toString().endsWith(knxproj)) {
				final var extractDir = project.getFileName().toString().replace(knxproj, "");
				final Path to = project.resolveSibling(extractDir);
				unzip(project, to);
				root = to;
			}

			try (var stream = Files.list(root)) {
				final var name = root.getFileName().toString();

				final var path = stream.filter(p -> p.getFileName().toString().startsWith("P-"))
						.filter(p -> Files.isDirectory(p) || p.getFileName().toString().endsWith(".zip")).findFirst()
						.orElseThrow(() -> new FileNotFoundException("KNX project does not contain project folder"));
				root = path;

				Document document = null;
				Presentation style = null;
				// check password protected project
				if (path.toString().endsWith(".zip") && isProjectEncrypted(path))
					; // delay parsing until decryption
				else if (!Files.isDirectory(path))
					throw new FileNotFoundException("no root directory found for parsing");
				else {
					style = readStyle(path);
					document = parse(path);
				}

				return new KnxProject(root, name, document, style);
			}
		}
		catch (final IOException e) {
			throw new UncheckedIOException(e);
		}
		catch (final Throwable e) {
			throw new KNXMLException("parsing " + project, e);
		}
	}

	private KnxProject(final Path project, final String name, final Document document, final Presentation style) {
		this.project = project;
		this.name = name;
		this.document = document;
		this.style = style;
	}

	public String name() { return name; }

	public URI uri() { return project.getParent().toUri(); }

	public boolean encrypted() { return document == null; }

	public void decrypt(final char[] projectPassword) {
		if (document != null)
			return;

		final var to = Path.of(project.toString().replace(".zip", ""));
		try {
			unzip(project, to, projectPassword);
			style = readStyle(to); // before finally deletes the temp directory
			document = parse(to);
		}
		catch (final IOException e) {
			throw new UncheckedIOException(e);
		}
		catch (final Throwable t) {
			throw new KNXMLException("loading encrypted project file \"" + project + "\"", t);
		}
		finally {
			Arrays.fill(projectPassword, (char) 0);
			deleteRecursively(to);
		}
	}

	public DatapointMap<StateDP> datapoints() throws KNXFormatException {
		if (encrypted())
			throw new KnxSecureException("project \"" + this + "\" is encrypted");

		final var datapoints = new DatapointMap<StateDP>();
		final var groupAddresses = document.getElementsByTagName("GroupAddress");
		final int length = groupAddresses.getLength();
		for (int i = 0; i < length; i++) {
			final var node = groupAddresses.item(i);
			final var attributes = node.getAttributes();

//			final var id = attribute(attributes, "Id", "");
			final var address = new GroupAddress(attribute(attributes, "Address", ""));
			final var name = attribute(attributes, "Name", "");
//			final var description = attribute(attributes, "Description", "");
			final var dpt = parseDpt(attribute(attributes, "DatapointType", ""));

			final var dp = new StateDP(address, name, (int) dpt[0], (String) dpt[1]);
			datapoints.add(dp);
		}
		return datapoints;
	}

	/**
	 * A Group Range of the project, with the ranges nested in it. A main group has its middle groups as
	 * {@code subRanges}; a range without nested ranges (for example a main group of a 2-level project) has an empty
	 * list. The start and end are raw 16-bit group address values.
	 */
	public record GroupRange(String name, int start, int end, List<GroupRange> subRanges) {}

	/**
	 * Returns the Group Address Style of the project, as stated in {@code project.xml}.
	 *
	 * @return the style, or empty if {@code project.xml} is missing or does not state a known style
	 * @throws KnxSecureException if the project is encrypted and has not been decrypted yet
	 */
	public Optional<Presentation> groupAddressStyle() {
		requireDecrypted();
		return Optional.ofNullable(style);
	}

	/**
	 * Returns the top-level Group Ranges of the project, in document order, each with its nested ranges.
	 *
	 * @return the Group Range tree, empty if the project has no Group Ranges
	 * @throws KnxSecureException if the project is encrypted and has not been decrypted yet
	 */
	public List<GroupRange> groupRanges() {
		requireDecrypted();
		final var ranges = document.getElementsByTagName("GroupRanges");
		return ranges.getLength() == 0 ? List.of() : parseGroupRanges(ranges.item(0));
	}

	/**
	 * Returns the Group Addresses whose {@code Central} flag is set. The flag is independent of {@link #datapoints()}.
	 *
	 * @return the Central Group Addresses, empty if none is marked
	 * @throws KNXFormatException if a Group Address in the project is invalid
	 * @throws KnxSecureException if the project is encrypted and has not been decrypted yet
	 */
	public Set<GroupAddress> centralGroupAddresses() throws KNXFormatException {
		requireDecrypted();
		final var central = new HashSet<GroupAddress>();
		final var groupAddresses = document.getElementsByTagName("GroupAddress");
		final int length = groupAddresses.getLength();
		for (int i = 0; i < length; i++) {
			final var attributes = groupAddresses.item(i).getAttributes();
			if (Boolean.parseBoolean(attribute(attributes, "Central", "false")))
				central.add(new GroupAddress(attribute(attributes, "Address", "")));
		}
		return Set.copyOf(central);
	}

	private void requireDecrypted() {
		if (encrypted())
			throw new KnxSecureException("project \"" + this + "\" is encrypted");
	}

	private static List<GroupRange> parseGroupRanges(final Node parent) {
		final var ranges = new ArrayList<GroupRange>();
		for (var node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
			if (node.getNodeType() != Node.ELEMENT_NODE || !"GroupRange".equals(node.getNodeName()))
				continue;
			final var attributes = node.getAttributes();
			ranges.add(new GroupRange(attribute(attributes, "Name", ""),
					Integer.parseInt(attribute(attributes, "RangeStart", "0")),
					Integer.parseInt(attribute(attributes, "RangeEnd", "0")),
					parseGroupRanges(node)));
		}
		return List.copyOf(ranges);
	}

	// A broken project.xml must not stop the upload, so a failure is logged and the style stays unknown.
	private static Presentation readStyle(final Path dir) {
		final var file = dir.resolve("project.xml");
		if (!Files.isRegularFile(file))
			return null;
		try {
			final var information = parseFile(file).getElementsByTagName("ProjectInformation");
			if (information.getLength() == 0)
				return null;
			final var value = attribute(information.item(0).getAttributes(), "GroupAddressStyle", "");
			return switch (value) {
				case "ThreeLevel" -> Presentation.ThreeLevelStyle;
				case "TwoLevel" -> Presentation.TwoLevelStyle;
				case "Free" -> Presentation.FreeStyle;
				default -> null;
			};
		}
		catch (final Exception e) {
			LoggerFactory.getLogger("calimero.tools.knxproject").warn("reading group address style from {}", file, e);
			return null;
		}
	}

	@Override
	public String toString() { return name(); }

	private static void unzip(final Path project, final Path to) throws IOException {
		final Logger logger = LoggerFactory.getLogger("calimero.tools.knxproject");
		logger.debug("unzip project into directory {}", to);
		try (var zis = new ZipInputStream(Files.newInputStream(project))) {
			for (var entry = zis.getNextEntry(); entry != null; entry = zis.getNextEntry()) {
				final var target = createPath(to, entry);
				if (!entry.isDirectory()) {
					logger.debug("extract {}", entry.getName());
					Files.copy(zis, target, StandardCopyOption.REPLACE_EXISTING);
				}
			}
		}
	}

	private static boolean isProjectEncrypted(final Path path) throws IOException {
		try (var zipFile = new ZipFile(path.toString())) {
			return zipFile.isEncrypted();
		}
	}

	private static void unzip(final Path protectedFile, final Path to, final char[] pwd) throws IOException {
		try (var zipFile = new ZipFile(protectedFile.toString())) {
			final var fileHeader = zipFile.getFileHeader("0.xml");
			final var enc = fileHeader.getEncryptionMethod();
			final var key = enc == EncryptionMethod.AES ? createAesKey(pwd) : pwd;
			zipFile.setPassword(key);
			zipFile.extractAll(to.toString());
		}
	}

	private static Path createPath(final Path baseDir, final ZipEntry zipEntry) throws IOException {
		final var path = baseDir.resolve(zipEntry.getName()).normalize();
		Files.createDirectories(path.getParent());
		return path;
	}

	private static void deleteRecursively(final Path path) {
		try (var files = Files.walk(path)) {
			files.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(File::delete);
		}
		catch (final IOException e) {
			e.printStackTrace();
		}
	}

	private static Document parse(final Path path) throws Exception {
		return parseFile(path.resolve("0.xml"));
	}

	private static Document parseFile(final Path file) throws Exception {
		final var builderFactory = DocumentBuilderFactory.newInstance();
		final var builder = builderFactory.newDocumentBuilder();
		return builder.parse(file.toFile());
	}

	private static String attribute(final NamedNodeMap attributes, final String name, final String defaultValue) {
		return Optional.ofNullable(attributes.getNamedItem(name)).map(Node::getNodeValue).orElse(defaultValue);
	}

	private static Object[] parseDpt(final String dpt) {
		final var mainSub = dpt.replace("DPT-", "").replace("DPST-", "").split("-", 0);
		int main = 0;
		var dptId = "";
		if (mainSub.length >= 1 && !mainSub[0].isEmpty())
			main = Integer.parseUnsignedInt(mainSub[0]);
		if (mainSub.length == 2)
			dptId = String.format("%d.%03d", main, Integer.parseUnsignedInt(mainSub[1]));
		return new Object[] { main, dptId };
	}

	private static final byte[] zipAesEncryptionSalt = "21.project.ets.knx.org".getBytes(StandardCharsets.UTF_8);

	// ETS6
	private static char[] createAesKey(final char[] pwd) {
		try {
			final byte[] key = deriveKey(pwd, zipAesEncryptionSalt, 65_536, 32);
			return Base64.getEncoder().encodeToString(key).toCharArray();
		}
		catch (InvalidKeyException | NoSuchAlgorithmException e) {
			throw new KnxSecureException("creating AES key for zip decryption", e);
		}
	}

	private static byte[] deriveKey(final char[] pwd, final byte[] salt, final int iterations, final int size)
			throws NoSuchAlgorithmException, InvalidKeyException {
		final var mac = hmac("HmacSHA256", macKey(pwd));

		mac.update(salt);
		final byte[] blockIdx = new byte[] { 0, 0, 0, 1 };
		byte[] input = mac.doFinal(blockIdx);
		final byte[] output = new byte[size];
		for (int i = 0; i < iterations; ++i) {
			for (int s = 0; s < size; ++s)
				output[s] ^= input[s];
			input = mac.doFinal(input);
		}
		return output;
	}

	private static byte[] macKey(final char[] pwd) {
		final var buffer = StandardCharsets.UTF_16LE.encode(CharBuffer.wrap(pwd));
		final int len = buffer.remaining();
		final byte[] macKey = new byte[len];
		buffer.get(macKey);
		buffer.clear().put(new byte[len]);
		return macKey;
	}

	private static Mac hmac(final String algorithm, final byte[] key)
			throws NoSuchAlgorithmException, InvalidKeyException {
		final var mac = Mac.getInstance(algorithm);
		mac.init(new SecretKeySpec(key, algorithm));
		return mac;
	}
}
