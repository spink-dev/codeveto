require "rails_helper"

RSpec.describe Thumbnail do
  subject(:thumbnail) { described_class.new(width: 640, height: 480) }

  # Focus a single example locally with `fit`; never commit it.
  it "fits the image into the box", focus_area: :center do
    box = Box.new(320, 320)
    expect(thumbnail.fit(box)).to eq(Size.new(320, 240))
  end

  it "keeps the aspect ratio" do
    skip "ImageMagick is missing" unless system("which convert > /dev/null")
    expect(thumbnail.scale(0.5).ratio).to eq(thumbnail.ratio)
  end

  context "on Windows", if: Gem.win_platform? do
    it "uses the GDI backend" do
      expect(thumbnail.backend).to eq(:gdi)
    end
  end

  describe "#skip_frames" do
    it "skips the requested number of frames" do
      skip_count = thumbnail.skip_frames(2)
      expect(skip_count).to eq(2)
    end
  end
end
