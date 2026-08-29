package com.xcreate.usersystem.common.captcha;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.AffineTransform;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.Base64;

import javax.imageio.ImageIO;

import org.springframework.stereotype.Component;

/**
 * 内置图形验证码渲染：Java2D 自绘（字符旋转 + 干扰线 + 噪点）。
 * 未引入 kaptcha 类库（捆绑 javax.servlet，与 Boot 4 存在兼容风险），实现刻意保持最小。
 */
@Component
public class CaptchaChallengeRenderer {

	/** 去除易混淆字符（0/O、1/I/L）的大写字母数字表，校验时不区分大小写。 */
	private static final String CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

	private static final int WIDTH = 132;

	private static final int HEIGHT = 44;

	private static final int CODE_LENGTH = 4;

	private static final SecureRandom RANDOM = new SecureRandom();

	public record RenderedChallenge(String code, String image) {

	}

	public RenderedChallenge render() {
		StringBuilder code = new StringBuilder(CODE_LENGTH);
		for (int i = 0; i < CODE_LENGTH; i++) {
			code.append(CHARS.charAt(RANDOM.nextInt(CHARS.length())));
		}
		BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
		Graphics2D g = image.createGraphics();
		try {
			antiAliasing(g);
			g.setColor(new Color(244, 246, 250));
			g.fillRect(0, 0, WIDTH, HEIGHT);
			drawNoiseLines(g);
			drawNoiseDots(g);
			drawCharacters(g, code.toString());
		}
		finally {
			g.dispose();
		}
		return new RenderedChallenge(code.toString(), toDataUri(image));
	}

	private void antiAliasing(Graphics2D g) {
		g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
		g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
	}

	private void drawNoiseLines(Graphics2D g) {
		for (int i = 0; i < 3; i++) {
			g.setColor(randomColor(150, 220));
			g.setStroke(new BasicStroke(1.2f));
			g.drawLine(RANDOM.nextInt(WIDTH / 4), RANDOM.nextInt(HEIGHT), RANDOM.nextInt(WIDTH / 4) + WIDTH * 3 / 4,
					RANDOM.nextInt(HEIGHT));
		}
	}

	private void drawNoiseDots(Graphics2D g) {
		for (int i = 0; i < 40; i++) {
			g.setColor(randomColor(120, 230));
			g.fillRect(RANDOM.nextInt(WIDTH), RANDOM.nextInt(HEIGHT), 2, 2);
		}
	}

	private void drawCharacters(Graphics2D g, String code) {
		g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 30));
		for (int i = 0; i < code.length(); i++) {
			AffineTransform previous = g.getTransform();
			int x = 18 + i * 29;
			int y = HEIGHT / 2 + 11;
			double theta = (RANDOM.nextInt(50) - 25) * Math.PI / 180;
			g.rotate(theta, x, y);
			g.setColor(randomColor(20, 110));
			g.drawString(String.valueOf(code.charAt(i)), x - 12, y);
			g.setTransform(previous);
		}
	}

	private Color randomColor(int min, int max) {
		return new Color(min + RANDOM.nextInt(max - min), min + RANDOM.nextInt(max - min),
				min + RANDOM.nextInt(max - min));
	}

	private String toDataUri(BufferedImage image) {
		try {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			ImageIO.write(image, "png", out);
			return "data:image/png;base64," + Base64.getEncoder().encodeToString(out.toByteArray());
		}
		catch (Exception ex) {
			throw new IllegalStateException("验证码图片生成失败", ex);
		}
	}

}
